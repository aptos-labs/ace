// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! What the protocol instances have in common: polling, child instances that live only while
//! their parent renews them ([`Children`]), the touch policy and the shutdown convention of
//! `run(cfg, shutdown_rx)`.

use super::super::chain::{self, AptosPqChain, ChainConfig, PqChain};
use super::super::shares::Tags;
use super::super::types::{addr_hex, Addr};
use super::{vss_dealer as dealer, vss_recipient as holder};
use crate::wlog;
use ace_state_store::PqState;
use anyhow::Result;
use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use vss_common::should_submit_rotating_touch;

/// What a protocol connects to: the chain, the account and the state store. Each protocol
/// opens what it uses ([`Connect::chain`], [`Connect::store`]): the first use in a process opens
/// it, later ones get the same.
#[derive(Debug, Clone)]
pub struct Connect {
    pub rpc_url: String,
    pub rpc_api_key: Option<String>,
    pub rpc_gas_key: Option<String>,
    /// The deployment's core address (`ace_core::core`).
    pub ace_core: String,
    pub account_addr: String,
    /// Ed25519 private key hex (0x prefix optional).
    pub account_sk_hex: String,
    /// `file://…`, `sqlite://…`, … ([`ace_state_store`]).
    pub state_store: String,
}

impl Connect {
    pub fn chain(&self) -> Result<Arc<AptosPqChain>> {
        chain::init_or_get(&ChainConfig {
            rpc_url: self.rpc_url.clone(),
            rpc_api_key: self.rpc_api_key.clone(),
            rpc_gas_key: self.rpc_gas_key.clone(),
            ace_core: self.ace_core.clone(),
            worker_addr: self.account_addr.clone(),
            worker_sk_hex: self.account_sk_hex.clone(),
        })
    }

    pub async fn store(&self) -> Result<Arc<PqState>> {
        crate::state_store::init_or_get(&self.state_store).await
    }
}

pub const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// A protocol reports true once its local duties have finished.
pub async fn retry(role: &str, session: &Addr, result: Result<bool>) -> bool {
    match result {
        Ok(true) => return false,
        Ok(false) => {}
        Err(e) => wlog!("pq: [{} {}] {:#}", role, hex::encode(&session[..4]), e),
    }
    tokio::time::sleep(POLL_INTERVAL).await;
    true
}

/// How long a child lives without its parent renewing it.
pub const CHILD_TTL: Duration = Duration::from_secs(30);

/// How long a stopping child gets to wind down before it is cut off.
const STOP_GRACE: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Running,
    /// Returned `Ok`: its duties are done.
    Done,
    /// Returned an error: a parent that still wants it starts it again.
    Failed,
}

struct Child {
    renew: watch::Sender<Instant>,
    renewed_at: Instant,
    outcome: Arc<Mutex<Outcome>>,
}

/// The child protocol instances of a parent, each alive only while the parent keeps renewing it.
///
/// A parent reads the current state, and for each child that state calls for, asks
/// [`Children::ensure`], every iteration. It never decides that a child is no longer wanted and
/// never remembers what it started: a child it does not ask for within the TTL is told to shut
/// down through its own `shutdown_rx`, winds down in its event loop, and ends. So does a child
/// whose parent is dropped or gone. A child that finished its duties is not started again while
/// it is renewed; one that failed is.
pub struct Children<K> {
    ttl: Duration,
    children: HashMap<K, Child>,
}

impl<K> Default for Children<K> {
    fn default() -> Self {
        Children { ttl: CHILD_TTL, children: HashMap::new() }
    }
}

impl<K: Eq + Hash + Clone> Children<K> {
    pub fn with_ttl(ttl: Duration) -> Self {
        Children { ttl, children: HashMap::new() }
    }

    /// Keep the child `key` alive for another TTL, starting it with `run` (a protocol's flat
    /// `run(cfg, shutdown_rx)`, built here) if it is not there or failed. `true` if it was
    /// started now. `label`: for the log.
    pub fn ensure<F, Fut>(&mut self, key: K, label: &str, run: F) -> bool
    where
        F: FnOnce(oneshot::Receiver<()>) -> Fut,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let now = Instant::now();
        let ttl = self.ttl;
        self.children.retain(|_, c| now.duration_since(c.renewed_at) < ttl);
        if let Some(c) = self.children.get_mut(&key) {
            if *c.outcome.lock().unwrap() != Outcome::Failed {
                c.renew.send_replace(now + ttl);
                c.renewed_at = now;
                return false;
            }
        }
        let (stop_tx, stop_rx) = oneshot::channel();
        let (renew, deadline) = watch::channel(now + ttl);
        let outcome = Arc::new(Mutex::new(Outcome::Running));
        tokio::spawn(supervise(label.to_string(), run(stop_rx), deadline, stop_tx, outcome.clone()));
        self.children.insert(key, Child { renew, renewed_at: now, outcome });
        true
    }

    /// Whether `key` is a child that has not lapsed.
    pub fn contains(&self, key: &K) -> bool {
        self.children.get(key).is_some_and(|c| c.renewed_at.elapsed() < self.ttl)
    }

    /// Forget the children that lapsed.
    pub fn sweep(&mut self) {
        let ttl = self.ttl;
        self.children.retain(|_, c| c.renewed_at.elapsed() < ttl);
    }
}

/// Run `child` until it ends, or its deadline passes without a renewal (or its parent is gone):
/// then tell it to shut down, and give it [`STOP_GRACE`] to wind down.
async fn supervise(
    label: String,
    child: impl Future<Output = Result<()>>,
    mut deadline: watch::Receiver<Instant>,
    stop: oneshot::Sender<()>,
    outcome: Arc<Mutex<Outcome>>,
) {
    tokio::pin!(child);
    let result = loop {
        let until = *deadline.borrow();
        tokio::select! {
            r = &mut child => break Some(r),
            _ = tokio::time::sleep_until(until) => {
                if *deadline.borrow() <= Instant::now() {
                    break None;
                }
            }
            renewed = deadline.changed() => {
                if renewed.is_err() {
                    break None;
                }
            }
        }
    };
    let result = match result {
        Some(r) => r,
        None => {
            let _ = stop.send(());
            match tokio::time::timeout(STOP_GRACE, &mut child).await {
                Ok(r) => r,
                Err(_) => {
                    wlog!("pq: [{label}] did not shut down in time: cut off");
                    Ok(())
                }
            }
        }
    };
    *outcome.lock().unwrap() = match result {
        Ok(()) => Outcome::Done,
        Err(e) => {
            wlog!("pq: [{label}] {e:#}");
            Outcome::Failed
        }
    };
}

/// Run `work` until it ends or `shutdown_rx` fires. A protocol that serves peers on a port
/// (`serving`) then keeps serving until `shutdown_rx` fires: everything it registered with the
/// pull server stays served.
pub async fn until_shutdown(
    mut shutdown_rx: oneshot::Receiver<()>,
    serving: bool,
    work: impl Future<Output = Result<()>>,
) -> Result<()> {
    tokio::select! {
        r = work => r?,
        _ = &mut shutdown_rx => return Ok(()),
    }
    if serving {
        wlog!("pq: duties done; still serving peers");
        keep_serving_until(shutdown_rx).await;
    }
    Ok(())
}

async fn keep_serving_until(mut shutdown_rx: oneshot::Receiver<()>) {
    loop {
        if let Ok(server) = super::super::http_server::init_or_get(None) {
            server.renew_all();
        }
        tokio::select! {
            _ = &mut shutdown_rx => return,
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    }
}

/// Run `fut` unless `stop` fires first: `None` then.
pub async fn until_stopped<T>(stop: &mut oneshot::Receiver<()>, fut: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        v = fut => Some(v),
        _ = stop => None,
    }
}

/// Who submits `pq_dkg::touch_entry` / `pq_dkr::touch_entry`: one rotating member of the
/// committee `idx` is in (of `n`) per second.
pub fn should_touch(idx: Option<usize>, n: usize) -> bool {
    idx.is_some_and(|i| should_submit_rotating_touch(i, n, POLL_INTERVAL.as_secs()))
}

/// Whether a running phase (`in_progress`) has passed its deadline (`expired(now)`): then every
/// participant touches, whatever its rotating slot, so the phase closes promptly (the chain
/// closes it only on a `touch`).
pub async fn phase_expired(chain: &AptosPqChain, in_progress: bool, expired: impl FnOnce(u64) -> bool) -> bool {
    if !in_progress {
        return false;
    }
    match chain.now_micros().await {
        Ok(now) => expired(now),
        Err(e) => {
            wlog!("pq: read ledger time: {:#}", e);
            false
        }
    }
}

/// The VSS dealer and holders a DKG or DKR runs: one holder per VSS session, plus the node's own
/// dealer (if any). Each is built from its flat configuration and run as a child; asking again
/// renews it.
#[derive(Default)]
pub struct VssClients {
    dealers: Children<Addr>,
    holders: Children<Addr>,
}

impl VssClients {
    /// Keep alive what the current state calls for, starting what is not running. `dealer`: the
    /// session this node deals. `pke_dk_hex`: the key the holders decrypt with; `None`: this node
    /// holds no key in these sessions, so it receives nothing (it can still deal).
    pub fn ensure(
        &mut self,
        connect: &Connect,
        tags: &Tags,
        serve_port: Option<u16>,
        pke_dk_hex: &Option<String>,
        sessions: &[Addr],
        dealer: Option<Addr>,
    ) {
        if let Some(dk) = pke_dk_hex {
            for &s in sessions {
                let cfg = holder::RunConfig {
                    connect: connect.clone(),
                    vss_session: addr_hex(&s),
                    pke_dk_hex: dk.clone(),
                    tag: tags.new.clone(),
                    old_tag: tags.old.clone(),
                };
                self.holders.ensure(s, &format!("vss holder {}", hex::encode(&s[..4])), move |rx| holder::run(cfg, rx));
            }
        }
        if let Some(s) = dealer {
            let cfg = dealer::RunConfig {
                connect: connect.clone(),
                vss_session: addr_hex(&s),
                serve_port,
                tag: tags.new.clone(),
                old_tag: tags.old.clone(),
            };
            self.dealers.ensure(s, &format!("vss dealer {}", hex::encode(&s[..4])), move |rx| dealer::run(cfg, rx));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A child that counts its starts, notes when it is told to shut down, and (if `finish`)
    /// returns at once.
    fn child(starts: &Arc<AtomicUsize>, stopped: &Arc<AtomicUsize>, finish: bool) -> impl FnOnce(oneshot::Receiver<()>) -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        let (starts, stopped) = (starts.clone(), stopped.clone());
        move |stop| {
            Box::pin(async move {
                starts.fetch_add(1, Ordering::SeqCst);
                if finish {
                    return Ok(());
                }
                let _ = stop.await;
                stopped.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    fn counters() -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
        (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)))
    }

    #[tokio::test(start_paused = true)]
    async fn a_renewed_child_runs_on_and_a_lapsed_one_is_told_to_shut_down() {
        let (starts, stopped) = counters();
        let mut children = Children::<u8>::with_ttl(Duration::from_secs(10));
        assert!(children.ensure(1, "c", child(&starts, &stopped, false)));
        for _ in 0..6 {
            tokio::time::sleep(Duration::from_secs(4)).await;
            assert!(!children.ensure(1, "c", child(&starts, &stopped, false)), "renewed, not restarted");
        }
        assert_eq!((starts.load(Ordering::SeqCst), stopped.load(Ordering::SeqCst)), (1, 0), "24 s on, with a 10 s TTL");
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert_eq!(stopped.load(Ordering::SeqCst), 1, "not asked for within the TTL: shut down by its own signal");
        assert!(!children.contains(&1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_parent_shuts_its_children_down() {
        let (starts, stopped) = counters();
        let mut children = Children::<u8>::with_ttl(Duration::from_secs(10));
        children.ensure(1, "c", child(&starts, &stopped, false));
        children.ensure(2, "c", child(&starts, &stopped, false));
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(children);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!((starts.load(Ordering::SeqCst), stopped.load(Ordering::SeqCst)), (2, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_finished_child_is_not_started_again_while_asked_for_but_a_failed_one_is() {
        let (starts, stopped) = counters();
        let mut children = Children::<u8>::with_ttl(Duration::from_secs(10));
        children.ensure(1, "done", child(&starts, &stopped, true));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!children.ensure(1, "done", child(&starts, &stopped, true)));
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        let failures = Arc::new(AtomicUsize::new(0));
        let failing = |n: &Arc<AtomicUsize>| {
            let n = n.clone();
            move |_stop: oneshot::Receiver<()>| async move {
                n.fetch_add(1, Ordering::SeqCst);
                Err::<(), _>(anyhow::anyhow!("no"))
            }
        };
        children.ensure(2, "failing", failing(&failures));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(children.ensure(2, "failing", failing(&failures)), "a failed child is started again");
        assert_eq!(failures.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn after_a_lapse_the_child_is_started_again() {
        let (starts, stopped) = counters();
        let mut children = Children::<u8>::with_ttl(Duration::from_secs(10));
        children.ensure(1, "c", child(&starts, &stopped, false));
        tokio::time::sleep(Duration::from_secs(12)).await;
        assert!(children.ensure(1, "c", child(&starts, &stopped, false)));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(starts.load(Ordering::SeqCst), 2);
    }
}
