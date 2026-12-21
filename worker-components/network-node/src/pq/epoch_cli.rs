// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One async client per epoch this worker belongs to. During E → E+1 the two
//! clients can run on the same node. E deals and serves the old side of each
//! resharing. E+1 receives the new side and runs any new DKGs. Both use the
//! same pull protocol, including the local fast path for pulls from ourselves.

use super::maintainer::NetworkObservation;
use super::node::epoch_change::{Client, Role};
use super::node::NodeContext;
use super::types::Addr;
use crate::wlog;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::watch;

/// An attempt can fail and be replaced without advancing the epoch number.
/// The successful attempt follows its client from candidate to current, even
/// across a version handoff. Genesis and epochs without secrets have no PQ id.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Epoch {
    number: u64,
    created_by: Option<Addr>,
}

/// The projection of one admitted network snapshot for this membership.
/// Pending epochs can already receive shares. Activation keeps the same task
/// and supplies the sessions a late or restarted member may need to finish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Pending,
    Active { recovery_sessions: Vec<Addr>, outgoing: Option<Outgoing> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Outgoing {
    session: Addr,
    /// Shared members register once through the new committee.
    register_key: bool,
}

/// Closing an epoch's channel retires its entire protocol tree.
#[derive(Default)]
pub(super) struct Clients {
    live: HashMap<Epoch, watch::Sender<Phase>>,
}

impl Clients {
    #[cfg(test)]
    pub(super) fn observe(&self, number: u64) -> Option<watch::Receiver<Phase>> {
        self.live.iter().find(|(id, _)| id.number == number).map(|(_, tx)| tx.subscribe())
    }

    pub(super) fn reconcile(&mut self, node: &Arc<NodeContext>, obs: &NetworkObservation) {
        let me = node.me();
        let running = obs.epoch_change.as_ref().filter(|e| !e.failed);
        let current = obs.cur_nodes.contains(&me).then_some(Epoch { number: obs.epoch, created_by: obs.pq_current });
        let next = running
            .filter(|e| e.nxt_nodes.contains(&me))
            .map(|e| Epoch { number: obs.epoch + 1, created_by: e.requires_pq_keys.then_some(e.session) });

        self.live.retain(|id, tx| (Some(*id) == current || Some(*id) == next) && !tx.is_closed());
        if let Some(id) = current {
            self.update(
                node,
                id,
                Phase::Active {
                    recovery_sessions: obs.pq_secret_sessions.clone(),
                    outgoing: running
                        .filter(|e| e.requires_pq_keys)
                        .map(|e| Outgoing { session: e.session, register_key: next.is_none() }),
                },
            );
        }
        if let Some(id) = next {
            self.update(node, id, Phase::Pending);
        }
    }

    fn update(&mut self, node: &Arc<NodeContext>, id: Epoch, phase: Phase) {
        use std::collections::hash_map::Entry;
        match self.live.entry(id) {
            Entry::Vacant(entry) => {
                let (tx, rx) = watch::channel(phase);
                tokio::spawn(run(id, node.clone(), rx));
                entry.insert(tx);
            }
            Entry::Occupied(entry) => {
                entry.get().send_if_modified(|old| {
                    if *old == phase {
                        return false;
                    }
                    *old = phase;
                    true
                });
            }
        }
    }
}

/// The maintainer owns network polling, ledger ordering and retirement.
/// Session calls resolve their own package, even across a version handoff.
/// Dropping the sender ends this membership and both of its protocol trees.
async fn run(id: Epoch, node: Arc<NodeContext>, mut phase: watch::Receiver<Phase>) {
    wlog!("network-node: [pq] starting epoch {} client", id.number);
    let mut incoming = None;
    let mut outgoing: Option<Client> = None;
    while phase.has_changed().is_ok() {
        match phase.borrow_and_update().clone() {
            Phase::Pending => {
                if let Some(session) = id.created_by {
                    incoming.get_or_insert_with(|| Client::start(node.clone(), session, Role::Incoming));
                }
            }
            Phase::Active { recovery_sessions, outgoing: change } => {
                if let Some(session) = id.created_by {
                    match &incoming {
                        Some(client) => client.promote(recovery_sessions),
                        None => {
                            incoming = Some(Client::start(node.clone(), session, Role::Promoted(recovery_sessions)))
                        }
                    }
                }
                if outgoing.as_ref().map(|c| c.session) != change.map(|c| c.session) {
                    outgoing = change
                        .map(|c| Client::start(node.clone(), c.session, Role::Source { register: c.register_key }));
                }
            }
        }
        if phase.changed().await.is_err() {
            break;
        }
    }
    wlog!("network-node: [pq] stopped epoch {} client", id.number);
}
