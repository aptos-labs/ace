// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Maintainer glue for the PQ protocols (monolith and maintainer modes, only with `--state-store`).
//!
//! * opens the process's chain connection, state store and pull server, and keeps one epoch
//!   client for each epoch this node has material of ([`super::epoch_cli`]); the pull server
//!   answers peers' pulls ([`PqMaintainer::serve_target`]);
//! * learns the versions of the ACE packages from the maintainer loop every iteration
//!   ([`PqMaintainer::set_versions`]: the current one, and the one endpoint reads go to), which
//!   routes the node's chain calls (`chain::versions`);
//! * acts on the maintainer loop's one network snapshot per iteration
//!   (`network::state_view_bcs`, [`PqMaintainer::on_state`]), unless it is older than one
//!   already used ([`SnapshotGuard`]). While the current version is not activated, the snapshot
//!   is the state that version starts from (the handoff in the core: the predecessor's final
//!   epoch), so the epoch changes shown, and with them what is kept, do not change across a
//!   handover;
//! * records ledger versions before handing sessions to the epoch clients;
//! * erases the material of every epoch change nothing else owns any more ([`erase_unneeded`];
//!   protocols.md §6.5). The request path reads the epoch keys and shares from the state store
//!   itself (`crate::secrets`).

use super::epoch_cli::Clients;
use super::chain::{AptosPqChain, PqChain};
use super::http_server::{self, HttpServer};
use super::protocols::common::Connect;
use ace_state_store::PqState;
use super::retention::{erase_unneeded, ShownEpochChanges, SnapshotGuard};
use super::http_server::PqServeTarget;
use super::types::Addr;
use crate::wlog;
use anyhow::Result;
use std::sync::{Arc, Mutex};

/// The running epoch change, as one snapshot shows it.
#[derive(Clone, Debug)]
pub struct RunningEpochChange {
    pub session: Addr,
    pub nxt_nodes: Vec<Addr>,
    /// The attempt has FAILED (final).
    pub failed: bool,
}

/// What the maintainer loop read from `network::state_view_bcs` this iteration.
pub struct NetworkObservation {
    pub epoch: u64,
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

    /// A node can contribute before joining, or after voting to leave.
    fn participating_in(&self, me: &Addr) -> Option<&RunningEpochChange> {
        self.epoch_change
            .as_ref()
            .filter(|e| !e.failed && (self.cur_nodes.contains(me) || e.nxt_nodes.contains(me)))
    }

    /// The epoch changes the view built from this snapshot lets node `me` store material for:
    /// the running epoch change if it has not FAILED and `me` is in its old or new committee;
    /// the current one if there are PQ secrets and `me` is in the committee (their sessions are
    /// in the view, so a late node may still store its share under it).
    pub fn handed_epoch_changes(&self, me: &Addr) -> Vec<Addr> {
        let mut out = Vec::new();
        if let Some(e) = self.participating_in(me) {
            out.push(e.session);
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
    chain: Arc<AptosPqChain>,
    store: Arc<PqState>,
    http: Arc<HttpServer>,
    connect: Connect,
    clients: Mutex<Clients>,
    guard: SnapshotGuard,
}

impl PqMaintainer {
    /// Open the chain connection, state store and pull server. The first network snapshot starts the epoch clients. `endpoint` is what
    /// the node registers as its own, if it is not registered yet.
    pub async fn start(connect: Connect, endpoint: String) -> Result<Arc<Self>> {
        let (chain, store) = (connect.chain()?, connect.store().await?);
        chain.ensure_endpoint(&endpoint).await?;
        // The maintainer's own HTTP server mounts the pull route: nothing to listen on here.
        let http = http_server::init_or_get(None)?;
        wlog!("network-node: [pq] node started (backend {})", "pilvi::vss");
        Ok(Arc::new(PqMaintainer {
            connect,
            chain,
            store,
            http,
            clients: Mutex::default(),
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
        PqServeTarget::Local(self.http.clone())
    }

    /// The state store the node's protocols write and its request path reads.
    pub fn store(&self) -> Arc<PqState> {
        self.store.clone()
    }

    /// One maintainer iteration on one network snapshot: unless the snapshot is older than one
    /// already used, store its ledger version for the epoch changes it hands to the node, update
    /// the epoch clients, and erase what nothing needs any more. A snapshot without a ledger
    /// version is used the same way, except that nothing is recorded or erased.
    pub async fn on_state(&self, obs: &NetworkObservation) {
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
        self.clients.lock().unwrap().reconcile(&self.connect, self.chain.me(), obs);
        let erased = erase_unneeded(&self.store, &obs.shown(), obs.ledger_version).await;
        self.guard.forget(&erased);
    }
}
