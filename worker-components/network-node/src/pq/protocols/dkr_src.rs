// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One old holder of a DKR (protocols §6.4), in the protocol between the n old holders, the n'
//! new holders and the `pq_dkr` session:
//!
//! - DUAL_GEN_MASK: deal one dual VSS session (if it holds its old share) and hold its position
//!   in every one.
//! - PUBLISH_MASKED_SECRET and AWAIT_NEW_HOLDER_ACKS: take part in the reconstruction of the
//!   masked secret, and keep serving it to the new holders ([`super::recon`]).
//! - DONE or FAILED: erase what it received.
//!
//! [`RunConfig`] is the flat configuration of `network-node pq-dkr-src`. The epoch-change client
//! starts the same for the outgoing committee.

use super::super::chain::*;
use super::super::chain::AptosPqChain;
use super::super::shares::{erase_received, has_share_from, short};
use super::super::types::{addr_hex, parse_addr, Addr};
use super::common::{as_child, phase_expired, retry, should_touch, until_shutdown, Children, Connect, VssClients};
use super::recon;
use crate::wlog;
use ace_state_store::PqState;
use anyhow::{bail, Result};
use std::sync::Arc;
use tokio::sync::oneshot;
use vss_common::normalize_account_addr;

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub connect: Connect,
    pub dkr_session: String,
    /// The `pq_dkg` or `pq_dkr` session whose output the old holders reshare.
    pub prev_session: String,
    /// The wire form of the decryption key of the key the DKR's sessions list for this node
    /// (`pke.DecryptionKey.toBytes()`), hex. `None`: this node holds no key there, so it
    /// receives no dealings (it still deals and reconstructs).
    pub pke_dk_hex: Option<String>,
    /// Port this process serves peer pulls on (see `vss_dealer::RunConfig`).
    pub serve_port: Option<u16>,
}

/// Run this node's part of the DKR as an old holder until the DKR is over, then (in a process
/// with a serve port) keep serving peers until `shutdown_rx` fires.
pub async fn run(cfg: RunConfig, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let (chain, store) = (cfg.connect.chain()?, cfg.connect.store().await?);
    let id = parse_addr(&normalize_account_addr(&cfg.dkr_session))?;
    let prev = parse_addr(&normalize_account_addr(&cfg.prev_session))?;
    let src = Src { chain, store, id, prev, connect: cfg.connect.clone(), serve_port: cfg.serve_port, pke_dk_hex: cfg.pke_dk_hex };
    let work = async {
        let mut state = State::default();
        while retry("dkr src", &id, src.advance(&mut state).await).await {}
        Ok(())
    };
    until_shutdown(shutdown_rx, cfg.serve_port.is_some(), work).await
}

#[derive(Default)]
struct State {
    vss: VssClients,
    recon: Children,
}

struct Src {
    chain: Arc<AptosPqChain>,
    store: Arc<PqState>,
    id: Addr,
    prev: Addr,
    connect: Connect,
    /// The port the dealer and the reconstruction of this node serve on.
    serve_port: Option<u16>,
    pke_dk_hex: Option<String>,
}

impl Src {
    async fn advance(&self, st: &mut State) -> Result<bool> {
        let (chain, id) = (&self.chain, self.id);
        chain.refresh_versions().await;
        let d = chain.pq_dkr(&id).await?;
        if d.previous_session != self.prev {
            bail!("the DKR reshares {}, not {}", addr_hex(&d.previous_session), addr_hex(&self.prev));
        }
        let Some(i) = d.current_nodes.iter().position(|a| *a == chain.me()) else { return Ok(true) };
        if matches!(d.state_code, DKR_STATE_DONE | DKR_STATE_FAIL) {
            self.finish(&d, st).await;
            return Ok(true);
        }
        if d.state_code == DKR_STATE_DUAL_GEN_MASK {
            self.deal_and_hold(st, &d, i).await?;
        } else {
            if st.vss.stop().await {
                super::dkr_dst::erase_unused(chain, &self.store, &d, |p| p < d.current_nodes.len()).await;
            }
            self.reconstruct(st, &d);
        }
        if self.should_touch(&d, i).await {
            chain.touch_pq_dkr(&id).await?;
        }
        Ok(false)
    }

    /// Deal this node's dual session if it holds its old share, and hold its position in every
    /// one. The old share can arrive late: the dealer starts only once the producing session has
    /// been checked against the store.
    async fn deal_and_hold(&self, st: &mut State, d: &PqDkrSession, i: usize) -> Result<()> {
        let kid = addr_hex(&d.original_session);
        let can_deal = has_share_from(&self.store, &kid, &d.old_epoch_change, &self.prev).await?;
        let dealer = if can_deal { d.vss_sessions.get(i).copied() } else { None };
        st.vss.discover(&self.connect, self.serve_port, &self.pke_dk_hex, &d.vss_sessions, dealer);
        Ok(())
    }

    /// Take part in the reconstruction of the masked secret.
    fn reconstruct(&self, st: &mut State, d: &PqDkrSession) {
        let cfg = recon::RunConfig { connect: self.connect.clone(), recon_session: addr_hex(&d.recon_session), serve_port: self.serve_port };
        st.recon.start(d.recon_session, as_child("recon", d.recon_session, move |rx| recon::run(cfg, rx)));
    }

    /// Every old holder while the dual sessions are being created (each touch creates one); then
    /// one rotating old holder per second, and everyone once a deadline has passed.
    async fn should_touch(&self, d: &PqDkrSession, i: usize) -> bool {
        let chain = &self.chain;
        let timed = |state: u8| d.state_code == state;
        let creating = d.state_code == DKR_STATE_DUAL_GEN_MASK && d.vss_sessions.len() < d.current_nodes.len();
        creating
            || should_touch(Some(i), d.current_nodes.len())
            || phase_expired(chain, timed(DKR_STATE_DUAL_GEN_MASK), |now| d.dealing_phase_expired(now)).await
            || phase_expired(chain, timed(DKR_STATE_AWAIT_NEW_HOLDER_ACKS), |now| now >= d.ack_deadline_micros).await
    }

    /// The DKR is over: stop, and erase this node's old-position shares of the masks (they must
    /// not outlive its old share) and the reconstructed value.
    async fn finish(&self, d: &PqDkrSession, st: &mut State) {
        st.vss.stop().await;
        st.recon.stop().await;
        erase_received(&self.chain, &self.store, &d.vss_sessions, |_, p| p < d.current_nodes.len()).await;
        if d.recon_session != [0u8; 32] {
            recon::release(&self.store, &d.recon_session).await;
        }
        wlog!("pq: [dkr {}] over: erased this old holder's material", short(&self.id));
    }
}
