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
//!   ([`PqMaintainer::on_state`]): the running attempt's key label
//!   (`network::pq_key_labels().pending`) if `epoch_change::pq_needs_key` says this node must
//!   register a key for it, and the sessions to work on (the running epoch change's subsessions
//!   plus the current PQ secrets, so a late node can still finish);
//! * erases the material of FAILED attempts right away ([`attempt_abandoned`],
//!   `PqNode::erase_attempt`; protocols.md §9.5);
//! * collects the state store by key label ([`label_retained`]);
//! * publishes this node's epoch decryption keys and PQ shares (current label, and previous label
//!   while it is retained) to the `/secrets` snapshot, for the request path
//!   (`http_server::flows::pq_prf`).

use super::chain::{AptosPqChain, PqChain};
use super::keys::share_keypair;
use super::node::{PqConfig, PqNode, PqView};
use super::transport::{HttpTransport, PqServeTarget};
use super::types::{addr_hex, parse_addr, Addr};
use super::vss::PilviVss;
use crate::secrets::{LocalSecrets, PqShareEntry, PqShareKey};
use crate::wlog;
use ace_state_store::PqState;
use anyhow::Result;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{watch, RwLock};
use vss_common::{pke_xwing, AptosRpc};

/// Tick period of the PQ node (it also ticks when the view changes).
pub const TICK_INTERVAL: Duration = Duration::from_secs(2);

/// How long the previous epoch's key label (its seed, decryption key, old shares and their
/// mask shares `A(β_i)`) is kept after this node first sees the new `current` label: the v5
/// buffer window during which previous-epoch shares are still served (the URH eviction delay).
pub const BUFFER_WINDOW: Duration = Duration::from_secs(30);

/// Whether the state store keeps `label` (protocols.md §9.5). `current` / `previous` are
/// `network::pq_key_labels()`; `buffer_passed`: [`BUFFER_WINDOW`] has passed since this node
/// first saw them.
///
/// - Labels above `current` belong to a running attempt: kept (a FAILED attempt's label is
///   erased separately, see [`attempt_abandoned`]).
/// - `current` (this epoch's key and shares): kept.
/// - `previous`: kept until the buffer window has passed.
/// - Anything else below `current` (older epochs, abandoned attempts, the bootstrap label 0):
///   deleted.
///
/// `current == 0` means the epoch was entered without a PQ secret (BLS-only transition); then
/// everything up to `previous` is old. Before any PQ epoch (`current == previous == 0`) nothing
/// is collected.
pub fn label_retained(label: u64, current: u64, previous: u64, buffer_passed: bool) -> bool {
    if current == 0 && previous == 0 {
        return true;
    }
    let floor = if current != 0 { current } else { previous + 1 };
    label >= floor || (label == previous && !buffer_passed)
}

/// Whether attempt `label` is abandoned (FAILED), so that its material is erased now
/// (protocols.md §9.5). `current` / `previous` / `pending` are `network::pq_key_labels()` (which
/// reports no pending label for a FAILED attempt); `failed`: `epoch_change::failed` of the
/// attempt's recorded session (`false` if unknown).
///
/// - Labels up to `max(current, previous)` are epochs (or older), handled by [`label_retained`].
/// - The pending label is running.
/// - A label below `pending` is dead: attempts run one at a time and labels increase. (A lagging
///   read can only show an older `pending`, so this never erases a running attempt.)
/// - Otherwise only an observed FAILED counts: `pending == 0` alone may be a lagging read taken
///   before the attempt started.
pub fn attempt_abandoned(label: u64, current: u64, previous: u64, pending: u64, failed: bool) -> bool {
    if label <= current.max(previous) || label == pending {
        return false;
    }
    label < pending || failed
}

struct Watermark {
    current: u64,
    previous: u64,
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
        let changed = v.as_ref().is_none_or(|old| old.key_label != view.key_label || old.sessions != view.sessions);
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

    /// One maintainer iteration: update the node's view, collect the store, publish the epoch
    /// decryption keys and PQ shares into `local` (the `/secrets` snapshot).
    pub async fn on_state(&self, obs: &NetworkObservation, local: &LocalSecrets) {
        let labels = match self.rpc.get_pq_key_labels(&self.ace).await {
            Ok(l) => Some(l),
            Err(e) => {
                wlog!("network-node: [pq] read network::pq_key_labels: {:#}", e);
                None
            }
        };
        let me = self.chain.me();
        let key_label = match (&obs.epoch_change, labels) {
            (Some((ec, nxt)), Some((_, _, pending))) if pending != 0 => {
                let needs = match self.chain.epoch_change_needs_key(ec).await {
                    Ok(b) => b,
                    Err(e) => {
                        // Fall back to committee membership (registering one key too many is
                        // harmless; missing one would make this node NO_KEY).
                        wlog!("network-node: [pq] epoch_change::pq_needs_key: {:#}", e);
                        obs.cur_nodes.contains(&me) || nxt.contains(&me)
                    }
                };
                if needs {
                    if let Err(e) = self.node.note_attempt(pending, ec).await {
                        wlog!("network-node: [pq] record attempt {}: {:#}", pending, e);
                    }
                }
                needs.then_some(pending)
            }
            _ => None,
        };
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
        publish_view(&self.view_tx, PqView { key_label, sessions });

        let Some((current, previous, pending)) = labels else { return };
        self.erase_abandoned(current, previous, pending).await;
        self.collect(current, previous).await;
        self.publish_epoch_keys(current, previous, &local.pq_epoch_keys).await;
        self.publish_shares(current, previous, &obs.pq_secrets, &local.pq_shares).await;
    }

    /// Erase the material of every FAILED attempt this node holds (protocols.md §9.5).
    async fn erase_abandoned(&self, current: u64, previous: u64, pending: u64) {
        let records = match self.node.attempt_records().await {
            Ok(r) => r,
            Err(e) => return wlog!("network-node: [pq] list attempts: {:#}", e),
        };
        for (label, ec) in records {
            if label <= current.max(previous) || label == pending {
                continue;
            }
            let failed = match ec {
                Some(ec) if label > pending => match self.chain.epoch_change_failed(&ec).await {
                    Ok(f) => f,
                    Err(e) => {
                        wlog!("network-node: [pq] epoch_change::failed({}): {:#}", addr_hex(&ec), e);
                        false
                    }
                },
                _ => false,
            };
            if !attempt_abandoned(label, current, previous, pending, failed) {
                continue;
            }
            match self.node.erase_attempt(label).await {
                Ok(n) => wlog!("network-node: [pq] attempt label {} FAILED: erased its material ({} entries)", label, n),
                Err(e) => wlog!("network-node: [pq] erase attempt {}: {:#}", label, e),
            }
        }
    }

    async fn collect(&self, current: u64, previous: u64) {
        let buffer_passed = {
            let mut w = self.watermark.lock().unwrap();
            match w.as_ref() {
                Some(m) if m.current == current && m.previous == previous => m.since.elapsed() >= BUFFER_WINDOW,
                _ => {
                    *w = Some(Watermark { current, previous, since: Instant::now() });
                    false
                }
            }
        };
        match self.store.gc_where(|l| label_retained(l, current, previous, buffer_passed)).await {
            Ok(r) if !r.is_empty() => wlog!(
                "network-node: [pq] state-store gc (labels current={} previous={}): seeds={:?} shares={:?} scratch={}",
                current,
                previous,
                r.seeds_deleted,
                r.shares_deleted,
                r.scratch_deleted.len()
            ),
            Ok(_) => {}
            Err(e) => wlog!("network-node: [pq] state-store gc: {:#}", e),
        }
    }

    async fn publish_epoch_keys(&self, current: u64, previous: u64, out: &RwLock<HashMap<u64, pke_xwing::DecryptionKey>>) {
        let mut keys = HashMap::new();
        for label in [current, previous] {
            if label == 0 || keys.contains_key(&label) {
                continue;
            }
            match self.store.get_epoch_seed(label).await {
                Ok(Some(seed)) => {
                    keys.insert(label, share_keypair(&seed).1);
                }
                Ok(None) => {}
                Err(e) => wlog!("network-node: [pq] read epoch seed {}: {:#}", label, e),
            }
        }
        *out.write().await = keys;
    }

    /// Publish this node's PQ shares under `current` and `previous` (the request path serves
    /// them). A share never changes under its `(keypair_id, label)`, so shares already published
    /// are kept as they are; only new ones are read from the store.
    async fn publish_shares(
        &self,
        current: u64,
        previous: u64,
        secrets: &[(Addr, u64)],
        out: &RwLock<HashMap<PqShareKey, PqShareEntry>>,
    ) {
        let usage: HashMap<String, u64> = secrets.iter().map(|(k, u)| (addr_hex(k), *u)).collect();
        let published = out.read().await.clone();
        let mut next = HashMap::new();
        for label in [current, previous] {
            if label == 0 {
                continue;
            }
            for kid in self.store.share_ids(label).await {
                let key = (kid.clone(), label);
                if let Some(e) = published.get(&key) {
                    next.insert(key, e.clone());
                    continue;
                }
                // Serve only secrets the chain lists as PQ secrets, under their on-chain usage.
                let Some(expected_usage) = usage.get(&kid).copied() else { continue };
                let Ok(addr) = parse_addr(&kid) else { continue };
                match self.node.load_share(&addr, label).await {
                    Ok(Some((_, share))) => {
                        let e = PqShareEntry::new(share, expected_usage);
                        wlog!("network-node: [pq] serving share of {} (label {}, slot {})", kid, label, e.slot());
                        next.insert(key, e);
                    }
                    Ok(None) => {}
                    Err(e) => wlog!("network-node: [pq] load share {} label {}: {:#}", kid, label, e),
                }
            }
        }
        *out.write().await = next;
    }
}

#[cfg(test)]
mod tests {
    use super::{attempt_abandoned, label_retained};

    #[test]
    fn abandoned_attempts() {
        // current 3, previous 1.
        assert!(!attempt_abandoned(3, 3, 1, 0, true), "current epoch: never");
        assert!(!attempt_abandoned(1, 3, 1, 0, true), "previous epoch: never");
        assert!(!attempt_abandoned(5, 3, 1, 5, true), "pending: running");
        assert!(!attempt_abandoned(5, 3, 1, 0, false), "no pending, not seen FAILED: maybe a lagging read");
        assert!(attempt_abandoned(5, 3, 1, 0, true), "seen FAILED");
        assert!(attempt_abandoned(4, 3, 1, 5, false), "a later attempt is running");
        assert!(!attempt_abandoned(6, 3, 1, 5, false), "above pending, not seen FAILED");
        assert!(attempt_abandoned(6, 3, 1, 5, true));
    }

    #[test]
    fn retention_by_label() {
        // No PQ epoch yet: nothing is collected (bootstrap label 0, running attempts).
        assert!(label_retained(0, 0, 0, true));
        assert!(label_retained(5, 0, 0, true));
        // First PQ epoch (current 3, previous none): bootstrap and abandoned attempts go.
        assert!(label_retained(0, 3, 0, false), "previous = 0 = bootstrap: kept for the buffer window");
        assert!(!label_retained(0, 3, 0, true));
        assert!(!label_retained(2, 3, 0, false));
        assert!(label_retained(3, 3, 0, true));
        assert!(label_retained(4, 3, 0, true), "a running attempt's label is kept");
        // Steady state: previous kept only during the buffer window; abandoned in between go.
        assert!(label_retained(3, 6, 3, false));
        assert!(!label_retained(3, 6, 3, true));
        assert!(!label_retained(4, 6, 3, false), "abandoned attempt");
        assert!(!label_retained(2, 6, 3, false));
        assert!(label_retained(6, 6, 3, true));
        assert!(label_retained(7, 6, 3, true));
        // BLS-only epoch after a PQ one (current 0, previous 6).
        assert!(label_retained(6, 0, 6, false));
        assert!(!label_retained(6, 0, 6, true));
        assert!(!label_retained(5, 0, 6, false));
        assert!(label_retained(7, 0, 6, true), "a running attempt's label is kept");
    }
}
