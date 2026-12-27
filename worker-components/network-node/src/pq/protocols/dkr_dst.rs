// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One new holder of a DKR (protocols §6.4), in the protocol between the n old holders, the n'
//! new holders and the `pq_dkr` session:
//!
//! - DUAL_GEN_MASK: hold its position in every dual VSS session.
//! - AWAIT_NEW_HOLDER_ACKS: the masked secret x is public. Fetch it from the old holders (checked
//!   against the hash the reconstruction agreed on), derive `s'_k = x - Σ_{j∈Q_ρ} b_j(β'_k)`,
//!   persist it, erase what it was derived from, and ACK.
//! - DONE or FAILED: erase what it received.
//!
//! [`RunConfig`] is the flat configuration of `network-node pq-dkr-dst`. The epoch-change client
//! starts the same for the incoming committee.

use super::super::chain::*;
use super::super::runtime::{Connect, Runtime};
use super::super::shares::{encode_share_record, erase_received, has_share_from, received_shares, short};
use super::super::transport::Backoff;
use super::super::types::{addr_hex, parse_addr, Addr};
use super::common::{phase_expired, retry, should_touch, until_shutdown, VssClients};
use super::recon;
use crate::wlog;
use anyhow::{anyhow, bail, Context, Result};
use std::sync::Arc;
use tokio::sync::oneshot;
use vss_common::normalize_account_addr;

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub connect: Connect,
    pub dkr_session: String,
    /// The wire form of the decryption key of the key the DKR's sessions list for this node
    /// (`pke.DecryptionKey.toBytes()`), hex. `None`: this node holds no key there, so it sits the
    /// DKR out.
    pub pke_dk_hex: Option<String>,
}

/// Run this node's part of the DKR as a new holder until the DKR is over.
pub async fn run(cfg: RunConfig, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let rt = Runtime::shared(&cfg.connect).await?;
    let id = parse_addr(&normalize_account_addr(&cfg.dkr_session))?;
    let dst = Dst { rt, id, connect: cfg.connect.clone(), pke_dk_hex: cfg.pke_dk_hex, backoff: Backoff::default() };
    let work = async {
        let mut vss = VssClients::default();
        while retry("dkr dst", &id, dst.advance(&mut vss).await).await {}
        Ok(())
    };
    until_shutdown(shutdown_rx, false, work).await
}

struct Dst {
    rt: Arc<Runtime>,
    id: Addr,
    connect: Connect,
    pke_dk_hex: Option<String>,
    backoff: Backoff,
}

/// Erase this node's shares in the sessions of `d` outside Q_ρ (cancelled masks) at the
/// positions satisfying `mine`.
pub(super) async fn erase_unused(rt: &Runtime, d: &PqDkrSession, mine: impl Fn(usize) -> bool) {
    let unused: Vec<Addr> =
        d.vss_sessions.iter().enumerate().filter(|(j, _)| !d.q_rho.contains(&(*j as u64))).map(|(_, v)| *v).collect();
    erase_received(rt, &unused, |_, p| mine(p)).await;
}

impl Dst {
    async fn advance(&self, vss: &mut VssClients) -> Result<bool> {
        let (rt, id) = (&self.rt, self.id);
        rt.refresh_versions().await;
        let d = rt.chain().pq_dkr(&id).await?;
        let Some(k) = d.new_nodes.iter().position(|a| *a == rt.me()) else { return Ok(true) };
        let n_old = d.current_nodes.len();
        if rt.is_erased(&d.epoch_change) || matches!(d.state_code, DKR_STATE_DONE | DKR_STATE_FAIL) {
            vss.stop().await;
            erase_received(rt, &d.vss_sessions, |_, p| p >= n_old).await;
            return Ok(true);
        }
        if d.new_infos[k].is_none() {
            wlog!("pq: [dkr {}] new holder {k} has no key in this DKR: it receives nothing and sits it out", short(&id));
            return Ok(true);
        }
        if d.state_code == DKR_STATE_DUAL_GEN_MASK {
            vss.discover(&self.connect, &self.pke_dk_hex, &d.vss_sessions, None);
        } else if vss.stop().await {
            erase_unused(rt, &d, |p| p >= n_old).await;
        }
        if d.state_code == DKR_STATE_AWAIT_NEW_HOLDER_ACKS {
            self.derive_share_and_ack(&d, k).await?;
        }
        if self.should_touch(&d, k).await {
            rt.chain().touch_pq_dkr(&id).await?;
        }
        Ok(false)
    }

    /// One rotating new holder per second while the DKR waits on the old holders; everyone once
    /// the ACK deadline has passed.
    async fn should_touch(&self, d: &PqDkrSession, k: usize) -> bool {
        let expired = |now: u64| d.state_code == DKR_STATE_AWAIT_NEW_HOLDER_ACKS && now >= d.ack_deadline_micros;
        should_touch(Some(k), d.new_nodes.len()) || phase_expired(&self.rt, true, expired).await
    }

    /// The masked secret is public: derive and persist `s'_k` unless done, then ACK unless done.
    async fn derive_share_and_ack(&self, d: &PqDkrSession, k: usize) -> Result<()> {
        let (rt, id) = (&self.rt, self.id);
        if !has_share_from(rt, &addr_hex(&d.original_session), &d.epoch_change, &id).await? && !self.derive_share(d, k).await? {
            return Ok(());
        }
        if !d.new_holder_acks.get(k).copied().unwrap_or(false) {
            rt.chain().dkr_ack(&id).await?;
        }
        Ok(())
    }

    /// `s'_k = x - Σ_{j∈Q_ρ} b_j(β'_k)`, persisted; `false` while x or a mask share is missing.
    async fn derive_share(&self, d: &PqDkrSession, k: usize) -> Result<bool> {
        let (rt, id) = (&self.rt, &self.id);
        let r = rt.chain().pq_recon(&d.recon_session).await?;
        if !recon::fetch_result(rt, &self.backoff, &d.recon_session, &r, k as u64).await? {
            return Ok(false);
        }
        let x_bytes = recon::stored_result(rt, &d.recon_session, &r).await?.ok_or_else(|| anyhow!("the reconstructed value vanished"))?;
        let x = pilvi::OpenedValue::from_bytes(&x_bytes).map_err(|e| anyhow!("reconstructed value: pilvi: {e}"))?;
        let q_rho: Vec<Addr> = d.q_rho.iter().map(|&j| d.vss_sessions[j as usize]).collect();
        let pos = d.current_nodes.len() + k;
        let mut b = Vec::with_capacity(q_rho.len());
        for (&j, (_, s)) in d.q_rho.iter().zip(received_shares(rt, &q_rho, pos).await?) {
            let Some(s) = s else {
                rt.warn_once(format!("dkr-b/{}/{}", hex::encode(id), j), || {
                    format!("pq: [dkr {}] waiting for b_{}(β'_{}) (not stored, not revealed)", short(id), j, k)
                });
                return Ok(false);
            };
            b.push(s);
        }
        let b_sum = pilvi::aggregate(&b).map_err(|e| anyhow!("pilvi aggregate: {e}"))?;
        drop(b);
        let s_new = pilvi::assemble_new_share(&b_sum, &x);
        if s_new.index() as usize != k {
            bail!("assembled share has index {} but this node is new holder {}", s_new.index(), k);
        }
        rt.store()
            .put_share(&addr_hex(&d.original_session), &d.epoch_change, &encode_share_record(id, &s_new))
            .await
            .context("persist new share")?;
        wlog!("pq: [dkr {}] new share persisted (epoch change {}, Q_rho {:?})", short(id), short(&d.epoch_change), d.q_rho);
        erase_received(rt, &q_rho, |_, p| p >= d.current_nodes.len()).await;
        if !d.current_nodes.contains(&rt.me()) {
            // No old-holder client of this node serves the value: this copy is not needed.
            recon::release(rt, &d.recon_session).await;
        }
        Ok(true)
    }
}
