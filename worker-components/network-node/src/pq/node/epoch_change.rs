// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One committee's side of a single epoch-change attempt. The network
//! still owns network::touch and reports promotion, rollback or retirement.
//! This client discovers its own protocol children from epoch_change::Session.

use super::client::POLL_INTERVAL;
use super::*;
use tokio::sync::watch;
use tokio::task::JoinSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::pq) enum Role {
    /// A returning member registers through its incoming client only.
    Source {
        register: bool,
    },
    Incoming,
    /// The epoch is live. Resume missed sessions from the handoff or
    /// snapshot, including after a restart or a change of version.
    Promoted(Vec<Addr>),
}

/// The owning epoch drops this handle on rollback or retirement. Dropping
/// the task set cancels the client, which in turn owns all its children.
pub(in crate::pq) struct Client {
    pub(in crate::pq) session: Addr,
    role: watch::Sender<Role>,
    _task: JoinSet<()>,
}

impl Client {
    pub(in crate::pq) fn start(node: Arc<NodeContext>, session: Addr, initial: Role) -> Self {
        let (role, rx) = watch::channel(initial);
        let mut tasks = JoinSet::new();
        tasks.spawn(run(node, session, rx));
        Self { session, role, _task: tasks }
    }

    pub(in crate::pq) fn promote(&self, sessions: Vec<Addr>) {
        self.role.send_replace(Role::Promoted(sessions));
    }
}

async fn run(node: Arc<NodeContext>, id: Addr, mut role: watch::Receiver<Role>) {
    let mut children = Children::default();
    let mut registration = JoinSet::new();
    if matches!(*role.borrow(), Role::Incoming | Role::Source { register: true }) {
        registration.spawn(register_if_needed(node.clone(), id));
    }
    while !node.is_erased(&id) {
        let phase = role.borrow_and_update().clone();
        if let Role::Promoted(sessions) = phase {
            registration.shutdown().await;
            for s in sessions {
                children.start(s, recover(node.clone(), s));
            }
            // Leave existing tasks to observe their terminal state.
            // Only missed DKGs can still assemble a share.
            children.finish().await;
            return;
        }
        match node.chain.epoch_change_subsessions(&id).await {
            Ok((dkrs, dkgs)) => {
                for s in dkrs {
                    if matches!(phase, Role::Source { .. }) {
                        children.start(s, dkr::source::run(node.clone(), s));
                    } else {
                        children.start(s, dkr::destination::run(node.clone(), s));
                    }
                }
                if phase == Role::Incoming {
                    for s in dkgs {
                        children.start(s, dkg::run(node.clone(), s));
                    }
                }
            }
            Err(e) => wlog!("pq: [epoch change {}] read subsessions: {e:#}", short(&id)),
        }
        tokio::select! {
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
            r = role.changed() => if r.is_err() { return; },
        }
    }
}

/// The current-secret list contains addresses without a session kind.
async fn recover(node: Arc<NodeContext>, s: Addr) {
    loop {
        match node.chain.session_kind(&s).await {
            Ok(SessionKind::PqDkg) => return dkg::run(node, s).await,
            // The DKR opening window closed before promotion. Only DKG
            // can still assemble a share from its stored contributions.
            Ok(SessionKind::PqDkr) => return,
            Ok(SessionKind::Other) => {}
            Err(e) => wlog!("pq: [session {}] read kind: {e:#}", short(&s)),
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

async fn register_if_needed(node: Arc<NodeContext>, id: Addr) {
    // Only committee members reach here. On a view error prefer an extra
    // registration to missing the key window.
    match node.chain.must_register(&id).await {
        Ok(false) => return,
        Err(e) => wlog!("pq: [epoch change {}] must_register: {e:#}", short(&id)),
        Ok(true) => {}
    }
    while !node.is_erased(&id) {
        match register(&node, id).await {
            Ok(()) => return,
            Err(e) => wlog!("pq: [epoch change {}] register: {e:#}", short(&id)),
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

pub(super) async fn register(node: &NodeContext, id: Addr) -> Result<()> {
    if node.is_erased(&id) {
        return Ok(());
    }
    match keys::ensure_attempt_key(node.chain.as_ref(), &node.store, &id, node.endpoint()).await? {
        keys::KeyAction::Registered { fresh_seed, .. } => {
            wlog!("pq: registered X-Wing epoch key and endpoint for epoch change {} (fresh_seed={})", addr_hex(&id), fresh_seed)
        }
        keys::KeyAction::Unusable { .. } => {
            wlog!("pq: WARNING: no epoch seed for registered key {}, cannot receive shares", addr_hex(&id))
        }
        keys::KeyAction::Existing { .. } => {}
    }
    Ok(())
}
