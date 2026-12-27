// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One DKG worker (protocols §6.2): the dealer of its own index and a recipient of every VSS
//! session of the DKG; once the DKG is DONE, the sum of the contributions of every qualified
//! dealer is its share.
//!
//! [`RunConfig`] is the flat configuration of `network-node pq-dkg`. The epoch-change client
//! starts the same with `pke_dk_hex: None` (the worker's key derives from the epoch seed it
//! registered).

use super::super::chain::*;
use super::super::keys;
use super::super::runtime::{Connect, Runtime};
use super::super::shares::{encode_share_record, erase_received, has_share_from, received_shares, short, Scope};
use super::super::types::{addr_hex, parse_addr, Addr};
use super::common::{phase_expired, retry, should_touch, until_shutdown, VssClients};
use crate::wlog;
use anyhow::{anyhow, bail, Context, Result};
use std::sync::Arc;
use tokio::sync::oneshot;
use vss_common::normalize_account_addr;

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub connect: Connect,
    pub dkg_session: String,
    /// The wire form of the decryption key of the key the session lists for this node
    /// (`pke.DecryptionKey.toBytes()`), hex. Given: the node is not registered through an epoch
    /// change, and creates the epoch seed its dealing derives from. `None`: the key derives from
    /// the epoch seed stored under the DKG's epoch change.
    pub pke_dk_hex: Option<String>,
    /// Port this process serves peer pulls on (see `vss_dealer::RunConfig`).
    pub serve_port: Option<u16>,
}

/// Run this node's part of the DKG until its share is persisted (or the DKG failed), then (with a
/// `serve_port`) keep serving peers until `shutdown_rx` fires.
pub async fn run(cfg: RunConfig, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let rt = Runtime::shared(&cfg.connect).await?;
    if let Some(port) = cfg.serve_port {
        rt.serve_on(port).await?;
    }
    let id = parse_addr(&normalize_account_addr(&cfg.dkg_session))?;
    if cfg.pke_dk_hex.is_some() {
        keys::ensure_epoch_seed(rt.store(), &rt.chain().pq_dkg(&id).await?.epoch_change).await?;
    }
    let dkg = Dkg { rt, id, connect: cfg.connect, pke_dk_hex: cfg.pke_dk_hex };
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
    rt: Arc<Runtime>,
    id: Addr,
    connect: Connect,
    pke_dk_hex: Option<String>,
}

impl Dkg {
    async fn advance(&self, vss: &mut VssClients) -> Result<bool> {
        let (rt, id) = (&self.rt, self.id);
        let mut g = rt.chain().pq_dkg(&id).await?;
        let ec = g.epoch_change;
        let Some(i) = g.workers.iter().position(|w| *w == rt.me()) else { return Ok(true) };
        if rt.is_erased(&ec) || g.state == DKG_STATE_FAIL {
            return Ok(true);
        }
        if dealing_phase(g.state) {
            let can_deal = rt.store().get_epoch_seed(&ec).await?.is_some();
            self.discover(vss, &g, i, can_deal);
            if should_touch(g.state == DKG_STATE_START_VSSS, Some(i), g.workers.len())
                || phase_expired(rt, g.state == DKG_STATE_VSS_IN_PROGRESS, |now| g.dealing_phase_expired(now)).await
            {
                rt.chain().touch_pq_dkg(&id).await?;
                g = rt.chain().pq_dkg(&id).await?;
                if dealing_phase(g.state) {
                    self.discover(vss, &g, i, can_deal);
                }
            }
        }
        if g.state != DKG_STATE_DONE {
            return Ok(g.state == DKG_STATE_FAIL);
        }
        vss.stop().await;
        if !has_share_from(rt, &addr_hex(&id), &ec, &id).await? && !self.finish(&g, i).await? {
            return Ok(false);
        }
        self.cleanup(&g, i).await;
        Ok(true)
    }

    fn discover(&self, vss: &mut VssClients, g: &PqDkgSession, i: usize, can_deal: bool) {
        let scope = Scope { ns: g.epoch_change, old_ns: None };
        let dealer = if can_deal { g.vss_sessions.get(i).copied() } else { None };
        vss.discover(&self.connect, scope, &self.pke_dk_hex, &g.vss_sessions, None, dealer);
    }

    /// DKG DONE: sum the contributions of every qualified dealer into this node's share and
    /// persist it. `false` while a contribution is missing.
    async fn finish(&self, g: &PqDkgSession, my_idx: usize) -> Result<bool> {
        let (rt, g_addr) = (&self.rt, &self.id);
        let (ec, kid) = (g.epoch_change, addr_hex(g_addr));
        let scope = Scope { ns: ec, old_ns: None };
        let qualified: Vec<usize> =
            (0..g.vss_sessions.len()).filter(|&j| g.qualified.get(j).copied().unwrap_or(false)).collect();
        let addrs: Vec<Addr> = qualified.iter().map(|&j| g.vss_sessions[j]).collect();
        let mut parts = Vec::with_capacity(addrs.len());
        for (j, (_, s)) in qualified.iter().zip(received_shares(rt, &scope, &addrs, my_idx).await?) {
            let Some(s) = s else {
                rt.warn_once(format!("dkg-missing/{kid}/{j}"), || {
                    format!("pq: [dkg {}] no share from qualified dealer {} (ACKed but not in the store?)", short(g_addr), j)
                });
                return Ok(false);
            };
            parts.push(s);
        }
        let share = pilvi::aggregate(&parts).map_err(|e| anyhow!("pilvi aggregate: {e}"))?;
        drop(parts);
        if share.index() as usize != my_idx {
            bail!("aggregated share has index {} but this node is worker {}", share.index(), my_idx);
        }
        rt.store().put_share(&kid, &ec, &encode_share_record(g_addr, &share)).await.context("persist DKG share")?;
        wlog!("pq: [dkg {}] share persisted (epoch change {}, {} qualified dealers)", short(g_addr), short(&ec), qualified.len());
        Ok(true)
    }

    /// Erase the per-dealer contributions once the DKG share is persisted.
    async fn cleanup(&self, g: &PqDkgSession, my_idx: usize) {
        erase_received(&self.rt, &Scope { ns: g.epoch_change, old_ns: None }, &g.vss_sessions, my_idx).await;
    }
}

