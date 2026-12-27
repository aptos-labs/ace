// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One committee's side of a single epoch-change attempt. The network
//! still owns network::touch and reports promotion, rollback or retirement.
//! This client discovers its own protocol children from epoch_change::Session and starts them
//! like any parent protocol: by building each child's flat configuration and calling its `run`.

use super::super::chain::*;
use super::super::keys;
use super::super::runtime::Runtime;
use super::super::shares::short;
use super::super::types::{addr_hex, Addr};
use super::common::{as_child, Children, POLL_INTERVAL};
use super::{dkg, dkr};
use crate::wlog;
use anyhow::Result;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::task::JoinSet;

/// What the maintainer's epoch clients run against.
pub struct Env {
    pub rt: Arc<Runtime>,
    /// This node's public endpoint, registered with every attempt it takes part in.
    pub endpoint: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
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
pub struct Client {
    pub session: Addr,
    role: watch::Sender<Role>,
    _task: JoinSet<()>,
}

impl Client {
    pub fn start(env: Arc<Env>, session: Addr, initial: Role) -> Self {
        let (role, rx) = watch::channel(initial);
        let mut tasks = JoinSet::new();
        tasks.spawn(run(env, session, rx));
        Self { session, role, _task: tasks }
    }

    pub fn promote(&self, sessions: Vec<Addr>) {
        self.role.send_replace(Role::Promoted(sessions));
    }
}

fn dkg_child(env: &Env, s: Addr) -> impl std::future::Future<Output = ()> {
    let cfg = dkg::RunConfig { connect: env.rt.connect().clone(), dkg_session: addr_hex(&s), pke_dk_hex: None, serve_port: None };
    as_child("dkg", s, move |rx| dkg::run(cfg, rx))
}

fn dkr_child(env: &Env, s: Addr, side: dkr::Side) -> impl std::future::Future<Output = ()> {
    let cfg = dkr::RunConfig {
        connect: env.rt.connect().clone(),
        dkr_session: addr_hex(&s),
        pke_dk_hex: None,
        serve_port: None,
        side: Some(side),
    };
    as_child("dkr", s, move |rx| dkr::run(cfg, rx))
}

async fn run(env: Arc<Env>, id: Addr, mut role: watch::Receiver<Role>) {
    let rt = &env.rt;
    let mut children = Children::default();
    let mut registration = JoinSet::new();
    if matches!(*role.borrow(), Role::Incoming | Role::Source { register: true }) {
        registration.spawn(register_if_needed(env.clone(), id));
    }
    while !rt.is_erased(&id) {
        let phase = role.borrow_and_update().clone();
        if let Role::Promoted(sessions) = phase {
            registration.shutdown().await;
            for s in sessions {
                children.start(s, recover(env.clone(), s));
            }
            // Leave existing tasks to observe their terminal state.
            // Only missed DKGs can still assemble a share.
            children.finish().await;
            return;
        }
        match rt.chain().epoch_change_subsessions(&id).await {
            Ok((dkrs, dkgs)) => {
                for s in dkrs {
                    let side = if matches!(phase, Role::Source { .. }) { dkr::Side::Old } else { dkr::Side::New };
                    children.start(s, dkr_child(&env, s, side));
                }
                if phase == Role::Incoming {
                    for s in dkgs {
                        children.start(s, dkg_child(&env, s));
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
async fn recover(env: Arc<Env>, s: Addr) {
    loop {
        match env.rt.chain().session_kind(&s).await {
            Ok(SessionKind::PqDkg) => return dkg_child(&env, s).await,
            // The DKR opening window closed before promotion. Only DKG
            // can still assemble a share from its stored contributions.
            Ok(SessionKind::PqDkr) => return,
            Ok(SessionKind::Other) => {}
            Err(e) => wlog!("pq: [session {}] read kind: {e:#}", short(&s)),
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

async fn register_if_needed(env: Arc<Env>, id: Addr) {
    let rt = &env.rt;
    // Only committee members reach here. On a view error prefer an extra
    // registration to missing the key window.
    match rt.chain().must_register(&id).await {
        Ok(false) => return,
        Err(e) => wlog!("pq: [epoch change {}] must_register: {e:#}", short(&id)),
        Ok(true) => {}
    }
    while !rt.is_erased(&id) {
        match register(&env, id).await {
            Ok(()) => return,
            Err(e) => wlog!("pq: [epoch change {}] register: {e:#}", short(&id)),
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

pub async fn register(env: &Env, id: Addr) -> Result<()> {
    let rt = &env.rt;
    if rt.is_erased(&id) {
        return Ok(());
    }
    match keys::ensure_attempt_key(rt.chain().as_ref(), rt.store(), &id, &env.endpoint).await? {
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
