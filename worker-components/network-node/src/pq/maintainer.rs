// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Maintainer glue for [`PqNode`] (monolith and maintainer modes, only with `--state-store`).
//!
//! * builds the node over the Aptos chain ([`AptosPqChain`]), HTTP transport and `pilvi::vss`,
//!   and runs its tick loop (every [`TICK_INTERVAL`], and whenever the view changes); a tick
//!   starts the node's work on every session (concurrent tasks, one per session and role, which
//!   pull what this node is missing), and the node answers peers' pulls
//!   ([`PqMaintainer::serve_target`]);
//! * derives the [`PqView`] from the network state each maintainer iteration
//!   ([`PqMaintainer::on_state`]): the running attempt's epoch change
//!   (`network::pq_epoch_changes().pending`) if `epoch_change::pq_needs_key` says this node must
//!   register a key for it, and the sessions to work on (the running epoch change's subsessions
//!   plus the current PQ secrets, so a late node can still finish);
//! * erases the material of every epoch change it no longer needs ([`retention`],
//!   [`erase_unretained`]; protocols.md §9.5);
//! * publishes this node's epoch decryption keys and PQ shares (current epoch change, and the
//!   previous one while it is retained) to the `/secrets` snapshot, for the request path
//!   (`http_server::flows::pq_prf`).

use super::chain::{AptosPqChain, PqChain};
use super::keys::{share_keypair, BOOTSTRAP_EPOCH_CHANGE};
use super::node::{PqConfig, PqNode, PqView};
use super::transport::{HttpTransport, PqServeTarget};
use super::types::{addr_hex, parse_addr, Addr};
use super::vss::PilviVss;
use crate::secrets::{LocalSecrets, PqEpochKeys, PqShareEntry, PqShareKey};
use crate::wlog;
use ace_state_store::PqState;
use anyhow::Result;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{watch, RwLock};
use vss_common::AptosRpc;

/// Tick period of the PQ node (it also ticks when the view changes).
pub const TICK_INTERVAL: Duration = Duration::from_secs(2);

/// How long the previous epoch change's material (its seed, decryption key, old shares and
/// their mask shares `A(β_i)`) is kept after this node first sees the new (current, previous)
/// pair: the v5 buffer window during which previous-epoch shares are still served (the URH
/// eviction delay).
pub const BUFFER_WINDOW: Duration = Duration::from_secs(30);

/// `network::pq_epoch_changes()`, `None` where the view returns `0x0`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PqEpochChanges {
    /// The attempt that set up the current epoch (`None`: no PQ epoch change did).
    pub current: Option<Addr>,
    /// The attempt that set up the epoch before it.
    pub previous: Option<Addr>,
    /// The running attempt, if it involves PQ keys and has not FAILED.
    pub pending: Option<Addr>,
}

/// What to do with the material of one epoch change this node holds ([`retention`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retention {
    Keep,
    Erase,
    /// Erase iff `network::pq_attempt_erasable` says so.
    AskChain,
}

/// Whether this node keeps what it stores for epoch change `ec` (protocols.md §9.5). `net` is
/// this node's latest read of `network::pq_epoch_changes()`; `buffer_passed`: [`BUFFER_WINDOW`]
/// has passed since this node first saw its (current, previous) pair.
///
/// - `current` (this epoch's key and shares) and `pending` (the running attempt): kept.
/// - `previous`: kept until the buffer window has passed, then erased.
/// - The bootstrap key's seed ([`BOOTSTRAP_EPOCH_CHANGE`]): kept until some PQ epoch change has
///   reached DONE, then erased (the key is never pinned, so nothing needs it).
/// - Anything else (older epochs, FAILED attempts, attempts this node's read does not show yet):
///   the chain decides. `network::pq_attempt_erasable` is one atomic view that says `true` only
///   for an attempt that FAILED, or that reached DONE and is none of current, previous and
///   pending; once `true` it stays `true`.
///
/// Why lagging or non-monotonic reads cannot erase what is still needed: a read is never ahead
/// of the chain, so the attempt that set up the current epoch shows up in `net` as current,
/// pending or not at all, and the running attempt as pending or not at all. Only the real
/// previous epoch change (or an older one) can show up as `previous`, and it is meant to go
/// after the buffer window. Whatever `net` does not show is left to the chain, whose view is
/// never `true` for an attempt that has not left the window. A read error keeps the material.
pub fn retention(ec: &Addr, net: &PqEpochChanges, buffer_passed: bool) -> Retention {
    if net.current.as_ref() == Some(ec) || net.pending.as_ref() == Some(ec) {
        return Retention::Keep;
    }
    if net.previous.as_ref() == Some(ec) {
        return if buffer_passed { Retention::Erase } else { Retention::Keep };
    }
    if *ec == BOOTSTRAP_EPOCH_CHANGE {
        let no_pq_epoch = net.current.is_none() && net.previous.is_none();
        return if no_pq_epoch { Retention::Keep } else { Retention::Erase };
    }
    Retention::AskChain
}

/// Erase the material of every epoch change `node` holds that [`retention`] (or, for
/// [`Retention::AskChain`], `chain`) says is no longer needed. Returns the epoch changes erased.
pub async fn erase_unretained(node: &PqNode, chain: &dyn PqChain, net: &PqEpochChanges, buffer_passed: bool) -> Vec<Addr> {
    let mut erased = Vec::new();
    for ec in node.held_epoch_changes().await {
        let erase = match retention(&ec, net, buffer_passed) {
            Retention::Keep => false,
            Retention::Erase => true,
            Retention::AskChain => chain.attempt_erasable(&ec).await.unwrap_or_else(|e| {
                wlog!("network-node: [pq] network::pq_attempt_erasable({}): {:#}", addr_hex(&ec), e);
                false
            }),
        };
        if !erase {
            continue;
        }
        match node.erase_attempt(&ec).await {
            Ok(n) => {
                wlog!("network-node: [pq] epoch change {} no longer needed: erased its material ({} entries)", addr_hex(&ec), n);
                erased.push(ec);
            }
            Err(e) => wlog!("network-node: [pq] erase epoch change {}: {:#}", addr_hex(&ec), e),
        }
    }
    erased
}

struct Watermark {
    current: Option<Addr>,
    previous: Option<Addr>,
    since: Instant,
}

/// What the maintainer loop observed in `network::state_view_v0_bcs` this iteration.
pub struct NetworkObservation {
    pub cur_nodes: Vec<Addr>,
    /// The running epoch change: its session and `nxt_nodes`.
    pub epoch_change: Option<(Addr, Vec<Addr>)>,
    /// `current_session` of every current secret with `scheme == GROUP_SCHEME_NONE`.
    pub pq_secret_sessions: Vec<Addr>,
    /// `(keypair_id, expected_usage)` of every current secret with `scheme == GROUP_SCHEME_NONE`.
    pub pq_secrets: Vec<(Addr, u64)>,
}

pub struct PqMaintainer {
    node: Arc<PqNode>,
    chain: Arc<AptosPqChain>,
    store: Arc<PqState>,
    rpc: AptosRpc,
    ace: String,
    view_tx: watch::Sender<Option<PqView>>,
    watermark: Mutex<Option<Watermark>>,
}

/// Spawn `node`'s tick loop: the first tick runs as soon as the first view is published
/// (whatever it is, including the empty bootstrap view, which registers the bootstrap key);
/// then it ticks every `interval` and whenever the view changes. Feed it with [`publish_view`].
///
/// A tick only starts the node's work and returns (`PqNode::tick`): the loop never waits for a
/// slow item, so a new session in the view gets its work started on the next tick. An item still
/// running from an earlier tick is not started again; items of sessions that have left the view
/// finish and are not restarted.
pub(crate) fn spawn_tick_loop(node: Arc<PqNode>, interval: Duration) -> watch::Sender<Option<PqView>> {
    let (view_tx, mut view_rx) = watch::channel(None::<PqView>);
    tokio::spawn(async move {
        if view_rx.wait_for(Option::is_some).await.is_err() {
            return;
        }
        loop {
            let view = view_rx.borrow_and_update().clone();
            if let Some(view) = view {
                node.tick(&view).await;
            }
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                r = view_rx.changed() => if r.is_err() { return; },
            }
        }
    });
    view_tx
}

/// Publish the maintainer's view to the tick loop. The first view always wakes it; later ones
/// only when they differ from the previous one (the loop also ticks on its timer).
pub(crate) fn publish_view(tx: &watch::Sender<Option<PqView>>, view: PqView) {
    tx.send_if_modified(|v| {
        let changed =
            v.as_ref().is_none_or(|old| old.epoch_change != view.epoch_change || old.sessions != view.sessions);
        *v = Some(view);
        changed
    });
}

impl PqMaintainer {
    /// Build the node and spawn its tick loop. The first tick runs on the first
    /// [`PqMaintainer::on_state`], even if its view is empty.
    pub fn start(
        rpc: AptosRpc,
        ace: String,
        account_addr: &str,
        sk: ed25519_dalek::SigningKey,
        store: Arc<PqState>,
    ) -> Result<Arc<Self>> {
        let chain = Arc::new(AptosPqChain::new(rpc.clone(), ace.clone(), account_addr, sk.clone())?);
        let transport = Arc::new(HttpTransport::new(chain.clone()));
        let node = Arc::new(PqNode::new(
            chain.clone(),
            store.clone(),
            Arc::new(PilviVss),
            transport,
            sk,
            PqConfig::default(),
        ));
        let view_tx = spawn_tick_loop(node.clone(), TICK_INTERVAL);
        wlog!("network-node: [pq] node started (backend {})", "pilvi::vss");
        Ok(Arc::new(PqMaintainer { node, chain, store, rpc, ace, view_tx, watermark: Mutex::new(None) }))
    }

    /// Who answers this process's PQ pull route (in-process).
    pub fn serve_target(&self) -> PqServeTarget {
        PqServeTarget::Local(self.node.clone())
    }

    /// One maintainer iteration: update the node's view, erase what is no longer needed, publish
    /// the epoch decryption keys and PQ shares into `local` (the `/secrets` snapshot).
    pub async fn on_state(&self, obs: &NetworkObservation, local: &LocalSecrets) {
        let net = match self.rpc.get_pq_epoch_changes(&self.ace).await {
            Ok([current, previous, pending]) => Some(PqEpochChanges { current, previous, pending }),
            Err(e) => {
                wlog!("network-node: [pq] read network::pq_epoch_changes: {:#}", e);
                None
            }
        };
        let epoch_change = self.key_target(obs, net.as_ref()).await;
        let sessions = self.sessions(obs).await;
        publish_view(&self.view_tx, PqView { epoch_change, sessions });

        let Some(net) = net else { return };
        let buffer_passed = self.buffer_passed(&net);
        erase_unretained(&self.node, self.chain.as_ref(), &net, buffer_passed).await;
        self.publish_epoch_keys(&net, &local.pq_epoch_keys).await;
        self.publish_shares(&net, &obs.pq_secrets, &local.pq_shares).await;
    }

    /// The epoch change this node must register a key for: the running attempt (`pending`) if
    /// `epoch_change::pq_needs_key` says so.
    async fn key_target(&self, obs: &NetworkObservation, net: Option<&PqEpochChanges>) -> Option<Addr> {
        let pending = net?.pending?;
        let needs = match self.chain.epoch_change_needs_key(&pending).await {
            Ok(b) => b,
            Err(e) => {
                wlog!("network-node: [pq] epoch_change::pq_needs_key: {:#}", e);
                // Fall back to committee membership (registering one key too many is harmless;
                // missing one would leave this node without a key) when the state view shows
                // the same attempt.
                let me = self.chain.me();
                match &obs.epoch_change {
                    Some((ec, nxt)) if *ec == pending => obs.cur_nodes.contains(&me) || nxt.contains(&me),
                    _ => false,
                }
            }
        };
        needs.then_some(pending)
    }

    /// The sessions to work on: the running epoch change's subsessions and the current secrets'.
    async fn sessions(&self, obs: &NetworkObservation) -> Vec<Addr> {
        let mut sessions = Vec::new();
        if let Some((ec, _)) = &obs.epoch_change {
            match self.chain.epoch_change_subsessions(ec).await {
                Ok((dkrs, dkgs)) => sessions.extend(dkrs.into_iter().chain(dkgs)),
                Err(e) => wlog!("network-node: [pq] epoch change {} subsessions: {:#}", addr_hex(ec), e),
            }
        }
        for s in &obs.pq_secret_sessions {
            if !sessions.contains(s) {
                sessions.push(*s);
            }
        }
        sessions
    }

    /// Whether [`BUFFER_WINDOW`] has passed since this node first saw `net`'s (current, previous).
    fn buffer_passed(&self, net: &PqEpochChanges) -> bool {
        let mut w = self.watermark.lock().unwrap();
        match w.as_ref() {
            Some(m) if m.current == net.current && m.previous == net.previous => m.since.elapsed() >= BUFFER_WINDOW,
            _ => {
                *w = Some(Watermark { current: net.current, previous: net.previous, since: Instant::now() });
                false
            }
        }
    }

    /// Publish the decryption keys of the current and previous epoch changes (current first: the
    /// request path tries them in this order) whose seeds this node still holds.
    async fn publish_epoch_keys(&self, net: &PqEpochChanges, out: &RwLock<PqEpochKeys>) {
        let mut keys: PqEpochKeys = Vec::new();
        for ec in [net.current, net.previous].into_iter().flatten() {
            if keys.iter().any(|(e, _)| *e == ec) {
                continue;
            }
            match self.store.get_epoch_seed(&ec).await {
                Ok(Some(seed)) => keys.push((ec, share_keypair(&seed).1)),
                Ok(None) => {}
                Err(e) => wlog!("network-node: [pq] read epoch seed {}: {:#}", addr_hex(&ec), e),
            }
        }
        *out.write().await = keys;
    }

    /// Publish this node's PQ shares under the current and previous epoch changes (the request
    /// path serves them). A share never changes under its `(keypair_id, epoch change)`, so shares
    /// already published are kept as they are; only new ones are read from the store.
    async fn publish_shares(
        &self,
        net: &PqEpochChanges,
        secrets: &[(Addr, u64)],
        out: &RwLock<HashMap<PqShareKey, PqShareEntry>>,
    ) {
        let usage: HashMap<String, u64> = secrets.iter().map(|(k, u)| (addr_hex(k), *u)).collect();
        let published = out.read().await.clone();
        let mut next = HashMap::new();
        for ec in [net.current, net.previous].into_iter().flatten() {
            for kid in self.store.share_ids(&ec).await {
                let key = (kid.clone(), ec);
                if let Some(e) = published.get(&key) {
                    next.insert(key, e.clone());
                    continue;
                }
                // Serve only secrets the chain lists as PQ secrets, under their on-chain usage.
                let Some(expected_usage) = usage.get(&kid).copied() else { continue };
                if let Some(e) = self.load_entry(&kid, &ec, expected_usage).await {
                    next.insert(key, e);
                }
            }
        }
        *out.write().await = next;
    }

    async fn load_entry(&self, kid: &str, ec: &Addr, expected_usage: u64) -> Option<PqShareEntry> {
        let addr = parse_addr(kid).ok()?;
        match self.node.load_share(&addr, ec).await {
            Ok(Some((_, share))) => {
                let e = PqShareEntry::new(share, expected_usage);
                wlog!("network-node: [pq] serving share of {} (epoch change {}, slot {})", kid, addr_hex(ec), e.slot());
                Some(e)
            }
            Ok(None) => None,
            Err(e) => {
                wlog!("network-node: [pq] load share {} epoch change {}: {:#}", kid, addr_hex(ec), e);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{retention, PqEpochChanges, Retention, BOOTSTRAP_EPOCH_CHANGE};
    use crate::pq::types::Addr;

    fn ec(b: u8) -> Addr {
        [b; 32]
    }

    fn net(current: Option<u8>, previous: Option<u8>, pending: Option<u8>) -> PqEpochChanges {
        PqEpochChanges { current: current.map(ec), previous: previous.map(ec), pending: pending.map(ec) }
    }

    #[test]
    fn current_and_pending_are_kept() {
        let n = net(Some(3), Some(1), Some(5));
        for buffer_passed in [false, true] {
            assert_eq!(retention(&ec(3), &n, buffer_passed), Retention::Keep, "current");
            assert_eq!(retention(&ec(5), &n, buffer_passed), Retention::Keep, "pending");
        }
    }

    #[test]
    fn previous_is_kept_for_the_buffer_window() {
        let n = net(Some(3), Some(1), None);
        assert_eq!(retention(&ec(1), &n, false), Retention::Keep);
        assert_eq!(retention(&ec(1), &n, true), Retention::Erase);
        // A BLS-only epoch after a PQ one: no current, the PQ one is previous.
        let n = net(None, Some(6), None);
        assert_eq!(retention(&ec(6), &n, false), Retention::Keep);
        assert_eq!(retention(&ec(6), &n, true), Retention::Erase);
    }

    #[test]
    fn bootstrap_key_is_kept_until_the_first_pq_epoch() {
        let b = BOOTSTRAP_EPOCH_CHANGE;
        assert_eq!(retention(&b, &net(None, None, None), true), Retention::Keep);
        assert_eq!(retention(&b, &net(None, None, Some(2)), true), Retention::Keep, "first attempt running");
        assert_eq!(retention(&b, &net(Some(2), None, None), false), Retention::Erase);
        assert_eq!(retention(&b, &net(None, Some(2), None), false), Retention::Erase);
    }

    #[test]
    fn anything_else_asks_the_chain() {
        let n = net(Some(3), Some(1), Some(5));
        for other in [2, 4, 6, 9] {
            assert_eq!(retention(&ec(other), &n, true), Retention::AskChain, "{other}");
        }
        // Before any PQ epoch, a running attempt the read does not show yet is not erased here.
        assert_eq!(retention(&ec(7), &net(None, None, None), true), Retention::AskChain);
    }

    /// The chain is at (current 5, previous 3, pending 7); this node's read lags at (current 3,
    /// previous 1, no pending). Nothing the chain still needs is erased locally: the real current
    /// (5) and the running attempt (7) are left to the chain view, which says `false` for both;
    /// the real previous (3) is the read's current.
    #[test]
    fn lagging_read_never_erases_a_running_attempt_or_the_real_current_epoch() {
        let lagging = net(Some(3), Some(1), None);
        for buffer_passed in [false, true] {
            assert_eq!(retention(&ec(5), &lagging, buffer_passed), Retention::AskChain, "real current");
            assert_eq!(retention(&ec(7), &lagging, buffer_passed), Retention::AskChain, "running attempt");
            assert_eq!(retention(&ec(3), &lagging, buffer_passed), Retention::Keep, "real previous");
        }
        assert_eq!(retention(&ec(1), &lagging, true), Retention::Erase, "older than the real previous");
    }
}
