// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! BCS mirrors of the PQ session resources (`get_session_bcs` of `pq_vss`, `pq_dkg`, `pq_dkr`;
//! wire-formats §5.5–§5.6). Field order must match the Move structs.

use super::{
    DEALING_PHASE_MICROS, DKG_STATE_VSS_IN_PROGRESS, DKR_STATE_VSS_IN_PROGRESS, VSS_STATE_CANCELLED,
    VSS_STATE_FAILED, VSS_STATE_SUCCESS,
};
use crate::pq::types::{Addr, VssLayout};
use anyhow::{anyhow, Result};
use serde::Deserialize;

/// BCS of `pq_vss::Session` (wire-formats §5.5).
#[derive(Clone, Debug, Deserialize)]
pub struct PqVssSessionBcs {
    pub dealer: Addr,
    pub share_holders: Vec<Addr>,
    /// t (dual sessions: t of the old segment).
    pub threshold: u64,
    /// Per position, the epoch change whose key of `share_holders[p]` the position's ciphertext
    /// is encrypted to (the key set's pin); `None`: the holder has no key in the attempt's key
    /// set (no ciphertext, no ACK; served by the reveal path).
    pub recipient_keys: Vec<Option<Addr>>,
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
    /// `worker_keys[i]`: what every VSS session pins for `workers[i]`: `Some(epoch_change)`, or
    /// `None` if the worker has no key in the attempt's key set.
    pub worker_keys: Vec<Option<Addr>>,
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
    pub new_holder_digests: Vec<Vec<u8>>,
    pub agreed_digest: Vec<u8>,
    /// The attempt's epoch-change id (as for [`PqDkgSession::epoch_change`]).
    pub epoch_change: Addr,
    /// Pins of `current_nodes` / `new_nodes` in every dual session (as for
    /// [`PqDkgSession::worker_keys`]).
    pub old_keys: Vec<Option<Addr>>,
    pub new_keys: Vec<Option<Addr>>,
    /// Start of the dealing phase (the move to VSS_IN_PROGRESS); 0 before.
    pub vss_start_micros: u64,
    /// Exclusive ledger-time deadline, set on the transition to AWAIT_DIGESTS.
    pub opening_deadline_micros: u64,
}

impl PqDkrSession {
    /// Q_ρ is frozen (it then holds at least n − f sessions, so it is never empty).
    pub fn frozen(&self) -> bool {
        !self.q_rho.is_empty()
    }

    /// As [`PqDkgSession::dealing_phase_expired`].
    pub fn dealing_phase_expired(&self, now: u64) -> bool {
        self.state_code == DKR_STATE_VSS_IN_PROGRESS && now >= self.vss_start_micros.saturating_add(DEALING_PHASE_MICROS)
    }
}
