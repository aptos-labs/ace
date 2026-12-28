// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One DKG worker (protocols §6.2): the dealer of its own index and a holder of every VSS
//! session of the DKG; once the DKG is DONE, the sum of the contributions of every qualified
//! dealer is its share.
//!
//! [`RunConfig`] is the flat configuration of `network-node pq-dkg`.

use super::super::chain::*;
use super::super::shares::{has_share_from, received_shares, short, store_share, Tags};
use super::super::types::{parse_addr, Addr};
use super::common::{phase_expired, retry, should_touch, until_shutdown, Connect, VssClients};
use crate::wlog;
use ace_state_store::PqState;
use anyhow::{anyhow, bail, Context, Result};
use std::sync::Arc;
use tokio::sync::oneshot;
use vss_common::normalize_account_addr;

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub connect: Connect,
    pub dkg_session: String,
    /// The wire form of the decryption key of the key the session lists for this node
    /// (`pke.DecryptionKey.toBytes()`), hex. `None`: this node holds no key in the session, so it
    /// receives nothing (it still deals).
    pub pke_dk_hex: Option<String>,
    /// Port this process serves peer pulls on (see `vss_dealer::RunConfig`).
    pub serve_port: Option<u16>,
    /// What the maintainer erases this DKG's material by: the epoch change it runs in. Given to
    /// the VSS sessions it starts, and written with the output share.
    pub tag: Option<String>,
}

/// Run this node's part of the DKG until its share is persisted (or the DKG failed), then (in a
/// process with a serve port) keep serving peers until `shutdown_rx` fires.
pub async fn run(cfg: RunConfig, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let (chain, store) = (cfg.connect.chain()?, cfg.connect.store().await?);
    let id = parse_addr(&normalize_account_addr(&cfg.dkg_session))?;
    let tags = Tags { new: cfg.tag.clone(), old: None };
    let dkg = Dkg { chain, store, id, tags, connect: cfg.connect.clone(), serve_port: cfg.serve_port, pke_dk_hex: cfg.pke_dk_hex };
    let work = async {
        let mut vss = VssClients::default();
        while retry("dkg", &id, dkg.advance(&mut vss).await).await {}
        Ok(())
    };
    until_shutdown(shutdown_rx, cfg.serve_port.is_some(), work).await
}

fn dealing_phase(state: u8) -> bool {
    state == DKG_STATE_START_VSSS || state == DKG_STATE_VSS_IN_PROGRESS
}

struct Dkg {
    chain: Arc<AptosPqChain>,
    store: Arc<PqState>,
    id: Addr,
    tags: Tags,
    connect: Connect,
    /// The port the dealer of this node's VSS session serves on.
    serve_port: Option<u16>,
    pke_dk_hex: Option<String>,
}

impl Dkg {
    async fn advance(&self, vss: &mut VssClients) -> Result<bool> {
        let (chain, id) = (&self.chain, self.id);
        chain.refresh_versions().await;
        let mut g = chain.pq_dkg(&id).await?;
        let Some(i) = g.workers.iter().position(|w| *w == chain.me()) else { return Ok(true) };
        if g.state == DKG_STATE_FAIL {
            vss.stop().await;
            return Ok(true);
        }
        if dealing_phase(g.state) {
            self.discover(vss, &g, i);
            let creating = g.state == DKG_STATE_START_VSSS;
            if creating
                || should_touch(Some(i), g.workers.len())
                || phase_expired(chain, g.state == DKG_STATE_VSS_IN_PROGRESS, |now| g.dealing_phase_expired(now)).await
            {
                chain.touch_pq_dkg(&id).await?;
                g = chain.pq_dkg(&id).await?;
                if dealing_phase(g.state) {
                    self.discover(vss, &g, i);
                }
            }
        }
        if g.state == DKG_STATE_AWAIT_WORKER_ACKS {
            vss.stop().await;
            self.derive_share_and_ack(&g, i).await?;
            if should_touch(Some(i), g.workers.len()) || phase_expired(chain, true, |now| now >= g.ack_deadline_micros).await {
                chain.touch_pq_dkg(&id).await?;
            }
            return Ok(false);
        }
        if g.state == DKG_STATE_DONE {
            vss.stop().await;
            return Ok(true);
        }
        Ok(false)
    }

    /// Q is frozen: sum the shares of Q into this node's share and persist it unless done, then
    /// ACK unless done.
    async fn derive_share_and_ack(&self, g: &PqDkgSession, i: usize) -> Result<()> {
        let id = self.id;
        if !has_share_from(&self.store, &id).await? && !self.finish(g, i).await? {
            return Ok(());
        }
        if !g.worker_acks.get(i).copied().unwrap_or(false) {
            self.chain.dkg_ack(&id).await?;
        }
        Ok(())
    }

    fn discover(&self, vss: &mut VssClients, g: &PqDkgSession, i: usize) {
        vss.discover(&self.connect, &self.tags, self.serve_port, &self.pke_dk_hex, &g.vss_sessions, g.vss_sessions.get(i).copied());
    }

    /// DKG DONE: sum the contributions of every qualified dealer into this node's share and
    /// persist it. `false` while a contribution is missing.
    async fn finish(&self, g: &PqDkgSession, my_idx: usize) -> Result<bool> {
        let g_addr = &self.id;
        let ec = g.epoch_change;
        let qualified: Vec<usize> =
            (0..g.vss_sessions.len()).filter(|&j| g.qualified.get(j).copied().unwrap_or(false)).collect();
        let addrs: Vec<Addr> = qualified.iter().map(|&j| g.vss_sessions[j]).collect();
        let mut parts = Vec::with_capacity(addrs.len());
        for (j, (_, s)) in qualified.iter().zip(received_shares(&self.chain, &self.store, &self.tags, &addrs, my_idx).await?) {
            let Some(s) = s else {
                wlog!("pq: [dkg {}] no share from qualified dealer {} (ACKed but not in the store?)", short(g_addr), j);
                return Ok(false);
            };
            parts.push(s);
        }
        let share = pilvi::aggregate(&parts).map_err(|e| anyhow!("pilvi aggregate: {e}"))?;
        drop(parts);
        if share.index() as usize != my_idx {
            bail!("aggregated share has index {} but this node is worker {}", share.index(), my_idx);
        }
        store_share(&self.store, self.tags.new.as_deref(), g_addr, g.expected_usage, &share).await.context("persist DKG share")?;
        wlog!("pq: [dkg {}] share persisted (epoch change {}, {} qualified dealers)", short(g_addr), short(&ec), qualified.len());
        Ok(true)
    }
}
