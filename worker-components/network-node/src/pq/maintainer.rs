// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Maintainer glue for [`PqNode`] (monolith and maintainer modes, only with `--state-store`).
//!
//! * builds the node over the Aptos chain ([`AptosPqChain`]), HTTP transport and `pilvi::vss`,
//!   and runs its tick loop (every [`TICK_INTERVAL`], and whenever the view changes); a tick
//!   starts the node's work on every session (concurrent tasks, one per session and role, which
//!   pull what this node is missing), and the node answers peers' pulls
//!   ([`PqMaintainer::serve_target`]);
//! * learns the versions of the ACE packages from the maintainer loop every iteration
//!   ([`PqMaintainer::set_versions`]: the current one, and the one endpoint reads go to), which
//!   routes the node's chain calls (`chain::versions`);
//! * acts on the maintainer loop's one network snapshot per iteration
//!   (`network::state_view_bcs`, [`PqMaintainer::on_state`]), unless it is older than one
//!   already used ([`SnapshotGuard`]). While the current version is not activated, the snapshot
//!   is the state that version starts from (the handoff in the core: the predecessor's final
//!   epoch), so the epoch changes shown, and with them what is kept, do not change across a
//!   handover;
//! * derives the [`PqView`] from it: the running epoch change if it needs PQ keys, has not
//!   FAILED and `epoch_change::pq_needs_key` says this node must register a key for it, and the
//!   sessions to work on (the running epoch change's subsessions plus the current PQ secrets, so
//!   a late node can still finish); before handing an epoch change to the node, it stores the
//!   snapshot's ledger version for it;
//! * erases the material of every epoch change it no longer needs ([`erase_unneeded`];
//!   protocols.md §6.5);
//! * publishes this node's epoch decryption keys and PQ shares (current epoch change, and the
//!   previous one while it is retained) to the `/secrets` snapshot, for the request path
//!   (`http_server::flows::pq_prf`).

use super::chain::{AptosPqChain, PqChain};
use super::keys::share_keypair;
use super::node::{PqConfig, PqNode, PqView};
use super::retention::{erase_unneeded, ShownEpochChanges, SnapshotGuard};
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
/// pair: the buffer window during which previous-epoch shares are still served.
pub const BUFFER_WINDOW: Duration = Duration::from_secs(30);

struct Watermark {
    current: Option<Addr>,
    previous: Option<Addr>,
    since: Instant,
}

/// The running epoch change, as one snapshot shows it.
#[derive(Clone, Debug)]
pub struct RunningEpochChange {
    pub session: Addr,
    pub nxt_nodes: Vec<Addr>,
    /// `epoch_change::requires_pq_keys`.
    pub requires_pq_keys: bool,
    /// The attempt has FAILED (final).
    pub failed: bool,
}

/// What the maintainer loop read from `network::state_view_bcs` this iteration.
pub struct NetworkObservation {
    /// Ledger version the snapshot was read at; `None` if the response had no usable header
    /// (then nothing is erased on it and no version is recorded from it).
    pub ledger_version: Option<u64>,
    pub cur_nodes: Vec<Addr>,
    pub epoch_change: Option<RunningEpochChange>,
    /// The epoch change that set up the current epoch, and the one before it.
    pub pq_current: Option<Addr>,
    pub pq_previous: Option<Addr>,
    /// `session` of every current secret (the session whose output the committee holds).
    pub pq_secret_sessions: Vec<Addr>,
    /// `(keypair_id, expected_usage)` of every current secret.
    pub pq_secrets: Vec<(Addr, u64)>,
}

impl NetworkObservation {
    pub fn shown(&self) -> ShownEpochChanges {
        ShownEpochChanges {
            current: self.pq_current,
            previous: self.pq_previous,
            running: self.epoch_change.as_ref().map(|e| e.session),
            running_failed: self.epoch_change.as_ref().is_some_and(|e| e.failed),
        }
    }

    /// The epoch changes the view built from this snapshot lets node `me` store material for:
    /// the running epoch change if it needs PQ keys, has not FAILED and `me` is in its old or new
    /// committee; the current one if there are PQ secrets and `me` is in the committee (their
    /// sessions are in the view, so a late node may still store its share under it).
    pub fn handed_epoch_changes(&self, me: &Addr) -> Vec<Addr> {
        let mut out = Vec::new();
        if let Some(e) = &self.epoch_change {
            if e.requires_pq_keys && !e.failed && (self.cur_nodes.contains(me) || e.nxt_nodes.contains(me)) {
                out.push(e.session);
            }
        }
        if let Some(c) = self.pq_current {
            if !self.pq_secret_sessions.is_empty() && self.cur_nodes.contains(me) {
                out.push(c);
            }
        }
        out
    }
}

pub struct PqMaintainer {
    node: Arc<PqNode>,
    chain: Arc<AptosPqChain>,
    store: Arc<PqState>,
    view_tx: watch::Sender<Option<PqView>>,
    watermark: Mutex<Option<Watermark>>,
    guard: SnapshotGuard,
}

/// Spawn `node`'s tick loop: the first tick runs as soon as the first view is published
/// (whatever it is); then it ticks every `interval` and whenever the view changes. Feed it with [`publish_view`].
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
        account_addr: &str,
        sk: ed25519_dalek::SigningKey,
        store: Arc<PqState>,
    ) -> Result<Arc<Self>> {
        let chain = Arc::new(AptosPqChain::new(rpc, account_addr, sk.clone())?);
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
        Ok(Arc::new(PqMaintainer {
            node,
            chain,
            store,
            view_tx,
            watermark: Mutex::new(None),
            guard: SnapshotGuard::default(),
        }))
    }

    /// Once per maintainer iteration: `current` is `core::current()`, `read` the version
    /// endpoint reads go to (`None`: the current one).
    pub fn set_versions(&self, current: Addr, read: Option<Addr>) {
        self.chain.set_versions(current, read);
    }

    /// Who answers this process's PQ pull route (in-process).
    pub fn serve_target(&self) -> PqServeTarget {
        PqServeTarget::Local(self.node.clone())
    }

    /// One maintainer iteration on one network snapshot: unless the snapshot is older than one
    /// already used, store its ledger version for the epoch changes it hands to the node, update
    /// the node's view, erase what is no longer needed, publish the epoch decryption keys and PQ
    /// shares into `local` (the `/secrets` snapshot). A snapshot without a ledger version is
    /// used the same way, except that nothing is recorded or erased.
    pub async fn on_state(&self, obs: &NetworkObservation, local: &LocalSecrets) {
        if let Err(newest) = self.guard.admit(obs.ledger_version) {
            wlog!(
                "network-node: [pq] snapshot at ledger version {} is older than one already used ({}): skipped",
                obs.ledger_version.unwrap_or_default(),
                newest
            );
            return;
        }
        let handed = obs.handed_epoch_changes(&self.chain.me());
        if let Err(e) = self.guard.record_all(&self.store, &handed, obs.ledger_version).await {
            wlog!("network-node: [pq] {:#}", e);
            return;
        }
        let epoch_change = self.key_target(obs).await;
        let sessions = self.sessions(obs).await;
        publish_view(&self.view_tx, PqView { epoch_change, sessions });

        let shown = obs.shown();
        let buffer_passed = self.buffer_passed(&shown);
        let erased = erase_unneeded(&self.node, &self.store, &shown, obs.ledger_version, buffer_passed).await;
        self.guard.forget(&erased);
        self.publish_epoch_keys(&shown, &local.pq_epoch_keys).await;
        self.publish_shares(&shown, &obs.pq_secrets, &local.pq_shares).await;
    }

    /// The epoch change this node must register a key for: the running one if it needs PQ keys,
    /// has not FAILED, and `epoch_change::pq_needs_key` says so.
    async fn key_target(&self, obs: &NetworkObservation) -> Option<Addr> {
        let ec = obs.epoch_change.as_ref().filter(|e| e.requires_pq_keys && !e.failed)?;
        let needs = match self.chain.epoch_change_needs_key(&ec.session).await {
            Ok(b) => b,
            Err(e) => {
                wlog!("network-node: [pq] epoch_change::pq_needs_key: {:#}", e);
                // Fall back to committee membership (registering one key too many is harmless;
                // missing one would leave this node without a key).
                let me = self.chain.me();
                obs.cur_nodes.contains(&me) || ec.nxt_nodes.contains(&me)
            }
        };
        needs.then_some(ec.session)
    }

    /// The sessions to work on: the running epoch change's subsessions and the current secrets'.
    async fn sessions(&self, obs: &NetworkObservation) -> Vec<Addr> {
        let mut sessions = Vec::new();
        if let Some(ec) = &obs.epoch_change {
            match self.chain.epoch_change_subsessions(&ec.session).await {
                Ok((dkrs, dkgs)) => sessions.extend(dkrs.into_iter().chain(dkgs)),
                Err(e) => wlog!("network-node: [pq] epoch change {} subsessions: {:#}", addr_hex(&ec.session), e),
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
    fn buffer_passed(&self, net: &ShownEpochChanges) -> bool {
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
    async fn publish_epoch_keys(&self, net: &ShownEpochChanges, out: &RwLock<PqEpochKeys>) {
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
        net: &ShownEpochChanges,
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
