// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One node's part of a DKR (protocols §6.4): the old holder `i` ([`source`]) and the new holder
//! `k` ([`destination`]), independent clients of the same session. Both use the same ledger-time
//! window for masked openings. A node in both committees runs both.
//!
//! [`RunConfig`] is the flat configuration of `network-node pq-dkr`. The epoch-change client
//! starts the same with `pke_dk_hex: None` and `side` set (the node's old and new committee
//! memberships have their own clients there).
//!
//! **Masked openings.** An old holder serves `y_i` only if it ACKed (was not publicly revealed
//! in) at least f + 1 of the `Q_ρ` sessions ([`may_serve_masked_opening`]): at most f `Q_ρ`
//! dealers are malicious, so one of those sessions has an honest dealer whose `a_j(β_i)` stays
//! hidden, and `y_i = s_i + ρ_i` hides `s_i`. Revealed positions elsewhere in `Q_ρ` do not
//! matter: a malicious dealer can get any honest recipient revealed, and revealing an honest
//! node's share of a malicious dealer's polynomial leaks nothing the dealer did not know. An
//! honest node that was online ACKed every honest dealing (at least n − f ≥ f + 1), so it always
//! serves. A node below the bound (it missed the ACK window, or had no key in the attempt)
//! withholds `y_i`; it counts toward f. A new holder with no key receives no openings and sits
//! the DKR out.
//!
//! An old holder that does not hold its old share (lost store) does not deal and sits the DKR out.

use super::super::chain::*;
use super::super::runtime::{Connect, Runtime};
use super::super::shares::{erase_received, Scope};
use super::super::types::{parse_addr, Addr, Segment};
use super::common::until_shutdown;
use anyhow::{anyhow, Result};
use futures::future::try_join_all;
use std::sync::Arc;
use tokio::sync::oneshot;
use vss_common::normalize_account_addr;

pub mod destination;
pub mod source;

/// Which committee's part of the DKR to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Old,
    New,
}

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub connect: Connect,
    pub dkr_session: String,
    /// The wire form of the decryption key of the key the session lists for this node
    /// (`pke.DecryptionKey.toBytes()`), hex. `None`: the key derives from the epoch seed stored
    /// under the DKR's epoch change.
    pub pke_dk_hex: Option<String>,
    /// Port this process serves peer pulls on (see `vss_dealer::RunConfig`).
    pub serve_port: Option<u16>,
    /// Only this committee's part. Set by the epoch-change client; `None`: every committee the
    /// node is in.
    pub side: Option<Side>,
}

/// Run this node's part of the DKR until its duties are done, then (with a `serve_port`) keep
/// serving peers until `shutdown_rx` fires.
pub async fn run(cfg: RunConfig, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let rt = Runtime::shared(&cfg.connect).await?;
    if let Some(port) = cfg.serve_port {
        rt.serve_on(port).await?;
    }
    let id = parse_addr(&normalize_account_addr(&cfg.dkr_session))?;
    let d = rt.chain().pq_dkr(&id).await?;
    let (old, new) = (d.current_nodes.contains(&rt.me()), d.new_nodes.contains(&rt.me()));
    if cfg.side.is_none() && !old && !new {
        return Err(anyhow!("this node is in neither committee of the DKR session"));
    }
    let inst = Instance { rt, id, connect: cfg.connect, pke_dk_hex: cfg.pke_dk_hex };
    let work = async {
        tokio::join!(
            async {
                if old && cfg.side != Some(Side::New) {
                    source::run(&inst, &d).await
                }
            },
            async {
                if new && cfg.side != Some(Side::Old) {
                    destination::run(&inst).await
                }
            },
        );
        Ok(())
    };
    until_shutdown(shutdown_rx, cfg.serve_port.is_some(), work).await
}

/// What both committees' clients of one DKR share.
pub(super) struct Instance {
    pub(super) rt: Arc<Runtime>,
    pub(super) id: Addr,
    pub(super) connect: Connect,
    pub(super) pke_dk_hex: Option<String>,
}

pub(super) fn dealing_phase(state: u8) -> bool {
    state == DKR_STATE_START_VSSS || state == DKR_STATE_VSS_IN_PROGRESS
}

/// Where the DKR's material is kept: under its attempt, and the old share under the old epoch
/// change.
pub(super) fn scope(d: &PqDkrSession) -> Scope {
    Scope { ns: d.epoch_change, old_ns: Some(d.old_epoch_change) }
}

/// The epoch change new holder `k` receives masked openings under: the DKR's attempt if the
/// session lists a key for it (`new_infos[k]`, the same in every dual session; sender and
/// receiver both read it from chain), `None` if it has no key.
pub(super) fn opening_key(d: &PqDkrSession, k: usize) -> Result<Option<Addr>> {
    let info = d.new_infos.get(k).ok_or_else(|| anyhow!("new holder {k} out of range"))?;
    Ok(info.as_ref().map(|_| d.epoch_change))
}

/// f of the DKR's old committee.
pub(super) fn old_fault_bound(d: &PqDkrSession) -> usize {
    (d.current_threshold as usize).saturating_sub(1)
}

/// The VSS sessions of Q_ρ.
pub(super) fn q_rho_sessions(d: &PqDkrSession) -> Vec<Addr> {
    d.q_rho.iter().map(|&j| d.vss_sessions[j as usize]).collect()
}

/// In how many Q_ρ sessions old position `i` ACKed. Every Q_ρ session succeeded, so each other
/// one revealed position `i` publicly (reveals are only for non-ACKers).
pub(super) async fn q_rho_acks(rt: &Runtime, d: &PqDkrSession, i: usize) -> Result<usize> {
    let sessions = try_join_all(d.q_rho.iter().map(|&j| rt.chain().pq_vss(&d.vss_sessions[j as usize]))).await?;
    Ok(sessions.iter().filter(|v| v.s.share_holder_acks.get(i).copied().unwrap_or(false)).count())
}

/// The withholding rule for masked openings (protocols.md §6.4 step 3): old holder `i` serves
/// `y_i = s_i + ρ_i`, `ρ_i = Σ_{j∈Q_ρ} a_j(β_i)`, only if it ACKed at least f + 1 of the Q_ρ
/// sessions (`acked_in_q_rho`; f of the old committee).
pub fn may_serve_masked_opening(acked_in_q_rho: usize, f: usize) -> bool {
    acked_in_q_rho > f
}

/// After Q_ρ froze: erase what we received in dual sessions outside Q_ρ (cancelled masks), in
/// the positions of `segment`.
pub(super) async fn erase_unused(rt: &Runtime, d: &PqDkrSession, segment: Segment) {
    let me = rt.me();
    let scope = scope(d);
    for (j, v_addr) in d.vss_sessions.iter().enumerate() {
        if d.q_rho.contains(&(j as u64)) {
            continue;
        }
        if let Ok(v) = rt.chain().pq_vss(v_addr).await {
            for p in v.positions_of(&me) {
                if v.layout.locate(p).is_some_and(|(s, _)| s == segment) {
                    erase_received(rt, &scope, &[*v_addr], p).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_opening_needs_f_plus_one_acked_q_rho_sessions() {
        // n = 4, f = 1: Q_ρ has 3 or 4 sessions. The attack case: revealed in the malicious
        // dealer's session only, ACKed the 3 honest ones: serves.
        assert!(may_serve_masked_opening(3, 1));
        assert!(may_serve_masked_opening(2, 1));
        assert!(!may_serve_masked_opening(1, 1)); // could be the one malicious dealer
        assert!(!may_serve_masked_opening(0, 1)); // NO_KEY / offline: revealed everywhere
        // n = 20, f = 6: an online honest node ACKs at least n − f = 14 honest dealings.
        assert!(may_serve_masked_opening(14, 6));
        assert!(may_serve_masked_opening(7, 6));
        assert!(!may_serve_masked_opening(6, 6));
    }
}
