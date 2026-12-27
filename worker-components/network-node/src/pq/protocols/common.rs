// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! What the protocol instances have in common: polling, ownership of child instances, the
//! touch policy and the shutdown convention of `run(cfg, shutdown_rx)`.

use super::super::runtime::{Connect, Runtime};
use super::super::shares::Scope;
use super::super::types::{addr_hex, Addr, Segment};
use super::{vss_dealer as dealer, vss_recipient as recipient};
use crate::wlog;
use anyhow::Result;
use std::collections::HashSet;
use std::future::Future;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use vss_common::should_submit_rotating_touch;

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

/// Run `work` until it ends or `shutdown_rx` fires. A protocol that serves peers on a port of its
/// own (`serving`) then keeps serving until `shutdown_rx` fires.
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

/// Who submits `pq_dkg::touch_entry` / `pq_dkr::touch_entry`: every participant while sessions
/// are being created (each touch creates one); afterwards one rotating old-committee member per
/// second.
pub fn should_touch(creating: bool, idx: Option<usize>, n: usize) -> bool {
    creating || idx.is_some_and(|i| should_submit_rotating_touch(i, n, POLL_INTERVAL.as_secs()))
}

/// Whether a running dealing phase (`in_progress`) has passed its deadline (`expired(now)`):
/// then every participant touches, whatever its rotating slot, so the phase closes promptly
/// (the chain closes it only on a `touch`).
pub async fn phase_expired(rt: &Runtime, in_progress: bool, expired: impl FnOnce(u64) -> bool) -> bool {
    use super::super::chain::PqChain;
    if !in_progress {
        return false;
    }
    match rt.chain().now_micros().await {
        Ok(now) => expired(now),
        Err(e) => {
            wlog!("pq: read ledger time: {:#}", e);
            false
        }
    }
}

/// The VSS dealer and recipients a DKG or DKR runs: one recipient per VSS session (for the
/// positions of the committee it serves), plus the node's own dealer (if any). Each is started
/// once, by building its flat configuration and calling its `run`.
#[derive(Default)]
pub struct VssClients {
    dealers: Children,
    recipients: Children,
    stopped: bool,
}

impl VssClients {
    /// Start what is not running yet. `dealer`: the session this node deals.
    pub fn discover(
        &mut self,
        connect: &Connect,
        scope: Scope,
        pke_dk_hex: &Option<String>,
        sessions: &[Addr],
        segment: Option<Segment>,
        dealer: Option<Addr>,
    ) {
        if self.stopped {
            return;
        }
        for &s in sessions {
            let cfg = recipient::RunConfig {
                connect: connect.clone(),
                vss_session: addr_hex(&s),
                pke_dk_hex: pke_dk_hex.clone(),
                scope: Some(scope),
                segment,
            };
            self.recipients.start(s, as_child("vss recipient", s, move |rx| recipient::run(cfg, rx)));
        }
        if let Some(s) = dealer {
            let cfg = dealer::RunConfig { connect: connect.clone(), vss_session: addr_hex(&s), serve_port: None, scope: Some(scope) };
            self.dealers.start(s, as_child("vss dealer", s, move |rx| dealer::run(cfg, rx)));
        }
    }

    /// Stop every client. `true` the first time only (that one cleans up the parent's scratch).
    pub async fn stop(&mut self) -> bool {
        if self.stopped {
            return false;
        }
        self.stopped = true;
        tokio::join!(self.dealers.stop(), self.recipients.stop());
        true
    }
}
