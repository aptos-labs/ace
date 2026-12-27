// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One committee's side of a single epoch-change attempt. The network
//! still owns network::touch and reports promotion, rollback or retirement.
//! This client discovers its own protocol children from epoch_change::Session and starts them
//! like any parent protocol: by building each child's flat configuration and calling its `run`.

use super::super::chain::*;
use super::super::keys;
use super::super::chain::AptosPqChain;
use super::super::shares::short;
use super::super::types::{addr_hex, Addr};
use super::common::{as_child, Children, Connect, POLL_INTERVAL};
use super::{dkg, dkr_dst, dkr_src};
use crate::wlog;
use ace_state_store::PqState;
use anyhow::Result;
use std::sync::Arc;
use tokio::task::JoinSet;

/// What the maintainer's epoch clients run against.
pub struct Env {
    pub chain: Arc<AptosPqChain>,
    pub store: Arc<PqState>,
    /// What the protocols this client starts connect to (the same chain and store).
    pub connect: Connect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// A returning member registers through its incoming client only.
    Source {
        register: bool,
    },
    Incoming,
}

/// The owning epoch drops this handle on rollback or retirement. Dropping
/// the task set cancels the client, which in turn owns all its children.
pub struct Client {
    pub session: Addr,
    _task: JoinSet<()>,
}

impl Client {
    pub fn start(env: Arc<Env>, session: Addr, role: Role) -> Self {
        let mut tasks = JoinSet::new();
        tasks.spawn(run(env, session, role));
        Self { session, _task: tasks }
    }
}

/// The key this node holds for epoch change `ec`, in the wire form; `None` if it lost its seed.
async fn epoch_dk(env: &Env, ec: &Addr) -> Result<Option<String>> {
    keys::epoch_dk_wire_hex(&env.store, ec).await
}

/// Build a child's configuration from its session, retrying until the chain answers.
async fn with_config<C, F, Fut>(role: &str, s: Addr, build: F) -> C
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<C>>,
{
    loop {
        match build().await {
            Ok(c) => return c,
            Err(e) => wlog!("pq: [{role} {}] read the session: {e:#}", short(&s)),
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

async fn dkg_child(env: Arc<Env>, s: Addr) {
    let cfg = with_config("dkg", s, || async {
        let g = env.chain.pq_dkg(&s).await?;
        Ok(dkg::RunConfig {
            connect: env.connect.clone(),
            dkg_session: addr_hex(&s),
            pke_dk_hex: epoch_dk(&env, &g.epoch_change).await?,
            serve_port: None,
        })
    })
    .await;
    as_child("dkg", s, move |rx| dkg::run(cfg, rx)).await
}

async fn dkr_src_child(env: Arc<Env>, s: Addr) {
    let cfg = with_config("dkr src", s, || async {
        let d = env.chain.pq_dkr(&s).await?;
        Ok(dkr_src::RunConfig {
            connect: env.connect.clone(),
            dkr_session: addr_hex(&s),
            prev_session: addr_hex(&d.previous_session),
            pke_dk_hex: epoch_dk(&env, &d.epoch_change).await?,
            serve_port: None,
        })
    })
    .await;
    as_child("dkr src", s, move |rx| dkr_src::run(cfg, rx)).await
}

async fn dkr_dst_child(env: Arc<Env>, s: Addr) {
    let cfg = with_config("dkr dst", s, || async {
        let d = env.chain.pq_dkr(&s).await?;
        Ok(dkr_dst::RunConfig {
            connect: env.connect.clone(),
            dkr_session: addr_hex(&s),
            pke_dk_hex: epoch_dk(&env, &d.epoch_change).await?,
        })
    })
    .await;
    as_child("dkr dst", s, move |rx| dkr_dst::run(cfg, rx)).await
}

async fn run(env: Arc<Env>, id: Addr, role: Role) {
    let mut children = Children::default();
    let mut registration = JoinSet::new();
    if matches!(role, Role::Incoming | Role::Source { register: true }) {
        registration.spawn(register_if_needed(env.clone(), id));
    }
    loop {
        match env.chain.epoch_change_subsessions(&id).await {
            Ok((dkrs, dkgs)) => {
                for s in dkrs {
                    if matches!(role, Role::Source { .. }) {
                        children.start(s, dkr_src_child(env.clone(), s));
                    } else {
                        children.start(s, dkr_dst_child(env.clone(), s));
                    }
                }
                if role == Role::Incoming {
                    for s in dkgs {
                        children.start(s, dkg_child(env.clone(), s));
                    }
                }
            }
            Err(e) => wlog!("pq: [epoch change {}] read subsessions: {e:#}", short(&id)),
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

async fn register_if_needed(env: Arc<Env>, id: Addr) {
    // Only committee members reach here. On a view error prefer an extra
    // registration to missing the key window.
    match env.chain.must_register(&id).await {
        Ok(false) => return,
        Err(e) => wlog!("pq: [epoch change {}] must_register: {e:#}", short(&id)),
        Ok(true) => {}
    }
    loop {
        match register(&env, id).await {
            Ok(()) => return,
            Err(e) => wlog!("pq: [epoch change {}] register: {e:#}", short(&id)),
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

pub async fn register(env: &Env, id: Addr) -> Result<()> {
    match keys::ensure_attempt_key(env.chain.as_ref(), &env.store, &id).await? {
        keys::KeyAction::Registered { fresh_seed, .. } => {
            wlog!("pq: registered X-Wing epoch key for epoch change {} (fresh_seed={})", addr_hex(&id), fresh_seed)
        }
        keys::KeyAction::Unusable { .. } => {
            wlog!("pq: WARNING: no epoch seed for registered key {}, cannot receive shares", addr_hex(&id))
        }
        keys::KeyAction::Existing { .. } => {}
    }
    Ok(())
}
