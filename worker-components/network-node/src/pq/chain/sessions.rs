// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! BCS mirrors of the PQ session resources (`get_session_bcs` of `pq_vss`, `pq_dkg`, `pq_dkr`;
//! wire-formats §5.5–§5.6). Field order must match the Move structs.

use super::{
    DEALING_PHASE_MICROS, DKG_STATE_VSS_IN_PROGRESS, DKR_STATE_DUAL_GEN_MASK, VSS_STATE_CANCELLED,
    VSS_STATE_FAILED, VSS_STATE_SUCCESS,
};
use super::aptos::xwing_from_pke;
use crate::pq::types::{Addr, VssLayout};
use anyhow::{anyhow, Result};
use serde::Deserialize;
use vss_common::{pke, pke_xwing};

/// BCS of `pq_vss::HolderInfo`: what a session knows about one holder (wire-formats §5.7): the
/// key its ciphertexts are encrypted to and the endpoint where it serves peer pulls.
#[derive(Clone, Debug, Deserialize)]
pub struct HolderInfo {
    pub pk: pke::EncryptionKey,
    pub endpoint: String,
}

impl HolderInfo {
    /// The holder's X-Wing key (anything else is an error: this network uses no other).
    pub fn xwing_key(&self) -> Result<pke_xwing::EncryptionKey> {
        xwing_from_pke(self.pk.clone())
    }
}

/// BCS of `pq_vss::Session` (wire-formats §5.5).
#[derive(Clone, Debug, Deserialize)]
pub struct PqVssSessionBcs {
    pub dealer: Addr,
    pub share_holders: Vec<Addr>,
    /// t (dual sessions: t of the old segment).
    pub threshold: u64,
    /// Per position, the key `share_holders[p]`'s ciphertext is encrypted to and the endpoint it
    /// serves pulls at; `None`: the holder has no key (no ciphertext, no ACK; served by the
    /// reveal path).
    pub holder_infos: Vec<Option<HolderInfo>>,
    pub state_code: u8,
    pub deal_time_micros: u64,
    pub commitments: Vec<Vec<u8>>,
    pub ct_digests: Vec<Vec<u8>>,
    pub challenge_seed: Vec<u8>,
    pub z_hash: Vec<u8>,
    pub share_holder_acks: Vec<bool>,
    pub reveal_verified: Vec<bool>,
    /// Dual sessions: n, the size of the old segment (positions `[0, n)`). Single sessions: 0.
    pub old_size: u64,
    /// Dual sessions: t' of the new segment. Single sessions: 0.
    pub new_threshold: u64,
}

impl PqVssSessionBcs {
    /// The position layout (`pq_vss::is_dual` / `dual_layout`, from the session itself).
    pub fn layout(&self) -> Result<VssLayout> {
        let n = self.share_holders.len();
        if self.old_size == 0 {
            return Ok(VssLayout::Single { n, t: self.threshold as usize });
        }
        let n_old = self.old_size as usize;
        if n_old >= n {
            return Err(anyhow!("pq_vss session: old_size {} with {} share holders", n_old, n));
        }
        Ok(VssLayout::Dual {
            n_old,
            t_old: self.threshold as usize,
            n_new: n - n_old,
            t_new: self.new_threshold as usize,
        })
    }
}

/// A `pq_vss` session plus its layout.
#[derive(Clone, Debug)]
pub struct PqVssSession {
    pub addr: Addr,
    pub layout: VssLayout,
    pub s: PqVssSessionBcs,
}

impl PqVssSession {
    pub fn new(addr: Addr, s: PqVssSessionBcs) -> Result<Self> {
        Ok(PqVssSession { addr, layout: s.layout()?, s })
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self.s.state_code, VSS_STATE_SUCCESS | VSS_STATE_FAILED | VSS_STATE_CANCELLED)
    }

    /// Global positions held by `who` (two in a dual session if it is in both committees).
    pub fn positions_of(&self, who: &Addr) -> Vec<usize> {
        self.s
            .share_holders
            .iter()
            .enumerate()
            .filter(|(_, a)| *a == who)
            .map(|(p, _)| p)
            .collect()
    }

    /// The endpoint `holder` serves pulls at: its info at the first position it holds (in a
    /// dual session the old segment comes first, where dealers are).
    pub fn endpoint_of(&self, holder: &Addr) -> Result<String> {
        let p = self.s.share_holders.iter().position(|a| a == holder).ok_or_else(|| anyhow!("not a holder of this session"))?;
        match self.s.holder_infos.get(p) {
            Some(Some(info)) => Ok(info.endpoint.clone()),
            _ => Err(anyhow!("holder at position {p} has no endpoint in this session")),
        }
    }

    pub fn commitments32(&self) -> Result<Vec<[u8; 32]>> {
        self.s
            .commitments
            .iter()
            .map(|c| c.as_slice().try_into().map_err(|_| anyhow!("commitment is not 32 bytes")))
            .collect()
    }

    pub fn z_hash32(&self) -> Result<[u8; 32]> {
        self.s.z_hash.as_slice().try_into().map_err(|_| anyhow!("z_hash is not 32 bytes"))
    }
}

/// BCS of `pq_dkg::Session`.
#[derive(Clone, Debug, Deserialize)]
pub struct PqDkgSession {
    pub caller: Addr,
    pub workers: Vec<Addr>,
    pub threshold: u64,
    pub expected_usage: u64,
    pub note: String,
    pub state: u8,
    pub vss_sessions: Vec<Addr>,
    pub qualified: Vec<bool>,
    /// The epoch-change id of the attempt that created the session (the address of its
    /// `epoch_change` session); the output share is stored under it.
    pub epoch_change: Addr,
    /// `worker_infos[i]`: the key and endpoint every VSS session carries for `workers[i]`, or
    /// `None` if the worker has no key.
    pub worker_infos: Vec<Option<HolderInfo>>,
    /// Start of the dealing phase (the move to VSS_IN_PROGRESS); 0 before.
    pub vss_start_micros: u64,
}

impl PqDkgSession {
    /// The dealing phase is running and its deadline has passed at `now`: a `touch` closes it.
    pub fn dealing_phase_expired(&self, now: u64) -> bool {
        self.state == DKG_STATE_VSS_IN_PROGRESS && now >= self.vss_start_micros.saturating_add(DEALING_PHASE_MICROS)
    }
}

/// BCS of `pq_dkr::Session` (wire-formats §5.6).
#[derive(Clone, Debug, Deserialize)]
pub struct PqDkrSession {
    pub caller: Addr,
    pub original_session: Addr,
    /// The `pq_dkg` / `pq_dkr` session whose output `current_nodes` hold (possibly created by an
    /// earlier version).
    pub previous_session: Addr,
    /// The epoch change under which `current_nodes` store their shares of the secret (the DKR's
    /// *old epoch change*).
    pub old_epoch_change: Addr,
    pub expected_usage: u64,
    pub note: String,
    pub current_nodes: Vec<Addr>,
    pub current_threshold: u64,
    pub new_nodes: Vec<Addr>,
    pub new_threshold: u64,
    pub state_code: u8,
    pub vss_sessions: Vec<Addr>,
    pub q_rho: Vec<u64>,
    /// The `pq_recon` session of the old holders. All zero until Q_ρ is frozen.
    pub recon_session: Addr,
    /// `new_nodes[k]` ACKed. Empty until the masked secret is public.
    pub new_holder_acks: Vec<bool>,
    /// The attempt's epoch-change id (as for [`PqDkgSession::epoch_change`]).
    pub epoch_change: Addr,
    /// Infos of `current_nodes` / `new_nodes` in every dual session (as for
    /// [`PqDkgSession::worker_infos`]).
    pub old_infos: Vec<Option<HolderInfo>>,
    pub new_infos: Vec<Option<HolderInfo>>,
    /// Start of the dealing phase (the creation of the last dual session); 0 before.
    pub vss_start_micros: u64,
    /// Exclusive ledger-time deadline for the new holders' ACKs; 0 until the masked secret is
    /// public.
    pub ack_deadline_micros: u64,
}

/// BCS of `pq_recon::Session`.
#[derive(Clone, Debug, Deserialize)]
pub struct PqReconSession {
    pub caller: Addr,
    pub holders: Vec<Addr>,
    /// The sharings whose shares each holder sums.
    pub sources: Vec<Addr>,
    pub infos: Vec<Option<HolderInfo>>,
    /// The hash each holder voted for; empty if it has not.
    pub votes: Vec<Vec<u8>>,
    pub state_code: u8,
    /// Empty until DONE.
    pub result_hash: Vec<u8>,
    pub deadline_micros: u64,
}

impl PqReconSession {
    /// The endpoint holder `i` serves its aggregate share at.
    pub fn endpoint(&self, i: usize) -> Result<String> {
        match self.infos.get(i) {
            Some(Some(info)) => Ok(info.endpoint.clone()),
            _ => Err(anyhow!("holder {i} has no endpoint in this session")),
        }
    }

    /// f of the holders: tolerated faults, and the number of equal votes that complete the
    /// session is f + 1.
    pub fn fault_bound(&self) -> usize {
        self.holders.len().saturating_sub(1) / 3
    }
}

impl PqDkrSession {
    /// The endpoint old holder `i` serves the masked secret at.
    pub fn old_endpoint(&self, i: usize) -> Result<String> {
        match self.old_infos.get(i) {
            Some(Some(info)) => Ok(info.endpoint.clone()),
            _ => Err(anyhow!("old holder {i} has no endpoint in this session")),
        }
    }

    /// As [`PqDkgSession::dealing_phase_expired`].
    pub fn dealing_phase_expired(&self, now: u64) -> bool {
        self.state_code == DKR_STATE_DUAL_GEN_MASK
            && self.vss_start_micros != 0
            && now >= self.vss_start_micros.saturating_add(DEALING_PHASE_MICROS)
    }
}
