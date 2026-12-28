// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One committee's side of a single epoch-change attempt (protocols §6): it registers this node's
//! epoch key, then starts, for each sub-session the attempt creates, the protocol that takes part
//! in it: a DKG, and a DKR old holder (`Role::Source`) or new holder (`Role::Incoming`). It ends
//! when the attempt is over (DONE or FAILED) and everything it started has ended.
//!
//! [`RunConfig`] is the flat configuration of `network-node pq-epoch-change`. The network
//! still owns `network::touch`; the maintainer's per-epoch clients ([`super::super::epoch_cli`])
//! start this for the epochs the node belongs to.

use super::super::chain::*;
use super::super::keys;
use super::super::chain::AptosPqChain;
use super::super::shares::short;
use super::super::types::{addr_hex, parse_addr, Addr};
use super::common::{as_child, until_shutdown, Children, Connect, POLL_INTERVAL};
use super::{dkg, dkr_dst, dkr_src};
use crate::wlog;
use ace_state_store::PqState;
use anyhow::Result;
use std::sync::Arc;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use vss_common::normalize_account_addr;

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub connect: Connect,
    /// The attempt's `epoch_change` session.
    pub epoch_change_session: String,
    pub role: Role,
    /// What the maintainer erases the attempt's material by, given to every protocol it starts:
    /// `tag` is the attempt itself, `old_tag` the epoch change the attempt reshares from.
    pub tag: Option<String>,
    pub old_tag: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A member of the outgoing committee: takes part in the DKRs as an old holder. `register`:
    /// it registers its key through this role, because it is not in the incoming committee (which
    /// registers through [`Role::Incoming`]).
    Source { register: bool },
    /// A member of the incoming committee: takes part in the DKRs as a new holder, and in the DKGs.
    Incoming,
}

/// What the protocol connects to.
struct Env {
    chain: Arc<AptosPqChain>,
    store: Arc<PqState>,
    connect: Connect,
    tag: Option<String>,
    old_tag: Option<String>,
}

/// Run this node's side of the attempt until it is over.
pub async fn run(cfg: RunConfig, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let env = Arc::new(Env {
        chain: cfg.connect.chain()?,
        store: cfg.connect.store().await?,
        connect: cfg.connect.clone(),
        tag: cfg.tag.clone(),
        old_tag: cfg.old_tag.clone(),
    });
    let id = parse_addr(&normalize_account_addr(&cfg.epoch_change_session))?;
    until_shutdown(shutdown_rx, false, async {
        follow(env, id, cfg.role).await;
        Ok(())
    })
    .await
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
            tag: env.tag.clone(),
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
            tag: env.tag.clone(),
            old_tag: env.old_tag.clone(),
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
            tag: env.tag.clone(),
            old_tag: env.old_tag.clone(),
        })
    })
    .await;
    as_child("dkr dst", s, move |rx| dkr_dst::run(cfg, rx)).await
}

async fn follow(env: Arc<Env>, id: Addr, role: Role) {
    let mut children = Children::default();
    let mut registration = JoinSet::new();
    if matches!(role, Role::Incoming | Role::Source { register: true }) {
        registration.spawn(register_if_needed(env.clone(), id));
    }
    loop {
        // The sub-sessions are read after the attempt is found over, so none is missed.
        let over = env.chain.epoch_change_over(&id).await;
        start_children(&env, &id, role, &mut children).await;
        if matches!(over, Ok(true)) {
            registration.shutdown().await;
            if children.is_idle() {
                return;
            }
        }
        if let Err(e) = over {
            wlog!("pq: [epoch change {}] read the attempt: {e:#}", short(&id));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

async fn start_children(env: &Arc<Env>, id: &Addr, role: Role, children: &mut Children) {
    match env.chain.epoch_change_subsessions(id).await {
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
        Err(e) => wlog!("pq: [epoch change {}] read subsessions: {e:#}", short(id)),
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

async fn register(env: &Env, id: Addr) -> Result<()> {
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
