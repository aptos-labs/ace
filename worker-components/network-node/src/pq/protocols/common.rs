// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! What the protocol instances have in common: polling, ownership of child instances, the
//! touch policy and the shutdown convention of `run(cfg, shutdown_rx)`.

use super::super::chain::{self, AptosPqChain, ChainConfig, PqChain};
use super::super::shares::Tags;
use super::super::types::{addr_hex, Addr};
use super::{vss_dealer as dealer, vss_recipient as holder};
use crate::wlog;
use ace_state_store::PqState;
use anyhow::Result;
use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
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

/// A parent's list of sub-sessions grows monotonically. Keep completed
/// identities until the parent exits so a repeated read never restarts one.
/// Dropping the parent cancels its subtree through JoinSet's drop guard.
#[derive(Default)]
pub struct Children {
    started: HashSet<Addr>,
    tasks: JoinSet<()>,
}

impl Children {
    pub fn start(&mut self, session: Addr, task: impl Future<Output = ()> + Send + 'static) {
        if self.started.insert(session) {
            self.tasks.spawn(task);
        }
    }

    /// Whether every child has ended (the ones that ended are collected).
    pub fn is_idle(&mut self) -> bool {
        while let Some(result) = self.tasks.try_join_next() {
            if let Err(e) = result {
                wlog!("pq: child client failed: {e}");
            }
        }
        self.tasks.is_empty()
    }

    pub async fn finish(&mut self) {
        while let Some(result) = self.tasks.join_next().await {
            if let Err(e) = result {
                wlog!("pq: child client failed: {e}");
            }
        }
    }

    pub async fn stop(&mut self) {
        self.tasks.shutdown().await;
    }
}

/// Run a child protocol instance (`run`, a child's flat `run(cfg, shutdown_rx)`) to its end. A
/// parent cancels it by dropping it; it is never told to shut down otherwise.
pub async fn as_child<F, Fut>(role: &str, session: Addr, run: F)
where
    F: FnOnce(oneshot::Receiver<()>) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let (_alive, shutdown_rx) = oneshot::channel();
    if let Err(e) = run(shutdown_rx).await {
        wlog!("pq: [{} {}] {:#}", role, hex::encode(&session[..4]), e);
    }
}

/// Run `work` until it ends or `shutdown_rx` fires. A protocol that serves peers on a port
/// (`serving`) then keeps serving until `shutdown_rx` fires.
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
        let _ = shutdown_rx.await;
    }
    Ok(())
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
/// dealer (if any). Each is started once, by building its flat configuration and calling its
/// `run`.
#[derive(Default)]
pub struct VssClients {
    dealers: Children,
    holders: Children,
    stopped: bool,
}

impl VssClients {
    /// Start what is not running yet. `dealer`: the session this node deals. `pke_dk_hex`: the
    /// key the holders decrypt with; `None`: this node holds no key in these sessions, so it
    /// receives nothing (it can still deal).
    pub fn discover(
        &mut self,
        connect: &Connect,
        tags: &Tags,
        serve_port: Option<u16>,
        pke_dk_hex: &Option<String>,
        sessions: &[Addr],
        dealer: Option<Addr>,
    ) {
        if self.stopped {
            return;
        }
        if let Some(dk) = pke_dk_hex {
            for &s in sessions {
                let cfg = holder::RunConfig {
                    connect: connect.clone(),
                    vss_session: addr_hex(&s),
                    pke_dk_hex: dk.clone(),
                    tag: tags.new.clone(),
                    old_tag: tags.old.clone(),
                };
                self.holders.start(s, as_child("vss holder", s, move |rx| holder::run(cfg, rx)));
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
            self.dealers.start(s, as_child("vss dealer", s, move |rx| dealer::run(cfg, rx)));
        }
    }

    /// Stop every client. `true` the first time only (that one cleans up).
    pub async fn stop(&mut self) -> bool {
        if self.stopped {
            return false;
        }
        self.stopped = true;
        tokio::join!(self.dealers.stop(), self.holders.stop());
        true
    }
}
