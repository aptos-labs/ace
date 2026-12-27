// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! What a node keeps of the sessions it takes part in, and where (protocols.md §6).
//!
//! Everything is stored under an epoch change: the address of an attempt's `epoch_change`
//! session (nodes register their epoch keys with it). A session's *attempt* is its
//! `epoch_change` field; its output share is stored under it. A DKR's *old epoch change* is its
//! `old_epoch_change` field, under which the old share `s_i` is stored. `<A>` below is the
//! attempt's epoch change as 64 hex digits ([`keys::attempt_prefix`]). A [`Scope`] names both.
//!
//! | Item | Where | Erased |
//! |---|---|---|
//! | final share | `share/<keypair_id>` under the attempt: `0x01 ‖ producing session (32) ‖ pilvi share` | with the epoch change (current + previous kept) |
//! | verified VSS share, DKG or new segment (`f_j(β_k)`, `b_j(β'_k)`) | scratch `vss/<session>/<p>` under the attempt | once the final share is persisted |
//! | verified VSS share, old segment (`a_j(β_i)`) | scratch `att/<A>/vss/<session>/<p>` under the DKR's old epoch change | with `s_i` (`A(β_i)` never outlives `s_i`) |
//! | `dkr_seed` | scratch `att/<A>/dkr-seed` under the DKR's old epoch change ([`keys::dkr_seed`]) | as `a_j(β_i)` |
//! | received masked opening from old slot `i` | scratch `open/<dkr>/<i>` under the attempt | once `s'_k` is persisted |
//! | opening digest | scratch `digest/<dkr>` under the attempt | once posted |
//!
//! Positions with no key (no key listed in the session) have no ciphertext and no scratch: their
//! share is recomputed from the public reveal when needed.

use super::chain::{PqChain, PqVssSession, VSS_STATE_SUCCESS};
use super::keys;
use super::runtime::Runtime;
use super::types::{Addr, VssLayout};
use super::vss::{CommitView, PilviVss, VssParams};
use crate::wlog;
use anyhow::{anyhow, bail, Result};
use futures::future::try_join_all;
use zeroize::Zeroizing;

/// Version byte of a stored share record.
pub const SHARE_RECORD_VERSION: u8 = 1;

/// Where the material of a session is kept in the state store: its attempt's epoch change, and,
/// for a DKR, the old epoch change the old segment's shares live under. A session that runs by
/// itself is its own attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub ns: Addr,
    pub old_ns: Option<Addr>,
}

impl Scope {
    pub fn standalone(session: &Addr) -> Scope {
        Scope { ns: *session, old_ns: None }
    }

    /// Where this node keeps its verified share at `position` of `v`: `None` for a position with
    /// no key (nothing is stored); `att/<A>/vss/…` under the old epoch change for an old-segment
    /// position of a DKR; `vss/…` under the attempt otherwise.
    pub fn slot(&self, v: &PqVssSession, position: usize) -> Result<Option<(Addr, String)>> {
        match v.s.holder_infos.get(position) {
            None => bail!("position {position} out of range"),
            Some(None) => return Ok(None),
            Some(Some(_)) => {}
        }
        if let (VssLayout::Dual { n_old, .. }, Some(old)) = (v.layout, self.old_ns) {
            if position < n_old {
                return Ok(Some((old, old_vss_name(&self.ns, &v.addr, position))));
            }
        }
        Ok(Some((self.ns, vss_name(&v.addr, position))))
    }
}

/// `0x01 ‖ producing session (32) ‖ pilvi share wire bytes` (kind 0x01).
pub fn encode_share_record(session: &Addr, share: &pilvi::Share) -> Zeroizing<Vec<u8>> {
    let body = pilvi::serialize_share(share);
    let mut out = Zeroizing::new(Vec::with_capacity(33 + body.len()));
    out.push(SHARE_RECORD_VERSION);
    out.extend_from_slice(session);
    out.extend_from_slice(&body);
    out
}

pub fn decode_share_record(b: &[u8]) -> Result<(Addr, pilvi::Share)> {
    let session = share_record_session(b).ok_or_else(|| anyhow!("malformed share record"))?;
    let share = pilvi::deserialize_share(&b[33..]).map_err(|e| anyhow!("share record: pilvi: {e}"))?;
    Ok((session, share))
}

fn share_record_session(b: &[u8]) -> Option<Addr> {
    if b.len() < 33 || b[0] != SHARE_RECORD_VERSION {
        return None;
    }
    b[1..33].try_into().ok()
}

/// `vss/<session>/<position>`: the scratch name of a verified share of a VSS session.
pub fn vss_name(vss: &Addr, position: usize) -> String {
    format!("vss/{}/{}", hex::encode(vss), position)
}

/// Old-segment share of attempt `attempt`, stored under the DKR's old epoch change.
pub fn old_vss_name(attempt: &Addr, vss: &Addr, position: usize) -> String {
    format!("{}{}", keys::attempt_prefix(attempt), vss_name(vss, position))
}

pub fn opening_prefix(dkr: &Addr) -> String {
    format!("open/{}/", hex::encode(dkr))
}

pub fn opening_name(dkr: &Addr, sender_pos: u64) -> String {
    format!("{}{}", opening_prefix(dkr), sender_pos)
}

pub fn digest_name(dkr: &Addr) -> String {
    format!("digest/{}", hex::encode(dkr))
}

pub fn short(a: &Addr) -> String {
    hex::encode(&a[..4])
}

/// Whether the share of `keypair_id` stored under `ec` was produced by `session`.
pub async fn has_share_from(rt: &Runtime, keypair_id: &str, ec: &Addr, session: &Addr) -> Result<bool> {
    Ok(rt
        .store()
        .get_share(keypair_id, ec)
        .await?
        .and_then(|raw| share_record_session(&raw))
        .is_some_and(|s| s == *session))
}

/// The share of position `p` of `v` that the dealer's public reveal gives (a revealed opening is
/// public, so any node can compute it).
pub async fn revealed_share(chain: &dyn PqChain, v: &PqVssSession, p: usize) -> Result<pilvi::Share> {
    let reveal = chain.vss_revealed_opening(&v.addr, p as u64).await?;
    let z = chain.vss_z(&v.addr).await?;
    let commitments = v.commitments32()?;
    let z_hash = v.z_hash32()?;
    let view = CommitView { commitments: &commitments, z_hash: &z_hash };
    PilviVss.share_from_reveal(&VssParams { session: v.addr, layout: v.layout }, p, &reveal, &z, &view)
}

/// The verified share this node holds at `position` of `v`: from the state store, or, if the
/// dealer revealed it publicly, from chain (then stored, unless the position has no key).
pub async fn received_share(rt: &Runtime, scope: &Scope, v: &PqVssSession, position: usize) -> Result<Option<pilvi::Share>> {
    let slot = scope.slot(v, position)?;
    if let Some((ec, name)) = &slot {
        if let Some(b) = rt.store().get_scratch(ec, name).await? {
            return Ok(Some(pilvi::deserialize_share(&b).map_err(|e| anyhow!("stored VSS share: pilvi: {e}"))?));
        }
    }
    if v.s.state_code == VSS_STATE_SUCCESS && v.s.reveal_verified.get(position).copied().unwrap_or(false) {
        let share = revealed_share(rt.chain().as_ref(), v, position).await?;
        if let Some((ec, name)) = &slot {
            rt.store().put_scratch(ec, name, &pilvi::serialize_share(&share)).await?;
        }
        rt.warn_once(format!("revealed/{}/{}", hex::encode(v.addr), position), || {
            format!("pq: [vss {}] position {} recovered from the public reveal", short(&v.addr), position)
        });
        return Ok(Some(share));
    }
    Ok(None)
}

/// This node's verified share at `position` of each of `sessions`, read concurrently, in order,
/// with the session state it was read from (`None` where neither stored nor revealed).
pub async fn received_shares(
    rt: &Runtime,
    scope: &Scope,
    sessions: &[Addr],
    position: usize,
) -> Result<Vec<(PqVssSession, Option<pilvi::Share>)>> {
    try_join_all(sessions.iter().map(|a| async move {
        let v = rt.chain().pq_vss(a).await?;
        let s = received_share(rt, scope, &v, position).await?;
        Ok::<_, anyhow::Error>((v, s))
    }))
    .await
}

/// Delete this node's stored contribution at `position` of each of `sessions` (best effort, logged).
pub async fn erase_received(rt: &Runtime, scope: &Scope, sessions: &[Addr], position: usize) {
    for v_addr in sessions {
        match rt.chain().pq_vss(v_addr).await {
            Ok(v) => {
                if let Ok(Some((ec, name))) = scope.slot(&v, position) {
                    if let Err(e) = rt.store().delete_scratch(&ec, &name).await {
                        wlog!("pq: [vss {}] erase contribution: {:#}", short(v_addr), e);
                    }
                }
            }
            Err(e) => wlog!("pq: [vss {}] read for cleanup: {:#}", short(v_addr), e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_state_store::PqState;
    use std::sync::Arc;

    #[test]
    fn share_record_round_trip() {
        let poly = pilvi::DualPolynomial::from_seed(&[1u8; 32], 2, 1).unwrap();
        let s = poly.eval_old(3).unwrap();
        let rec = encode_share_record(&[7u8; 32], &s);
        assert_eq!(share_record_session(&rec), Some([7u8; 32]));
        let (sess, back) = decode_share_record(&rec).unwrap();
        assert_eq!(sess, [7u8; 32]);
        assert!(back.ct_eq(&s));
        assert!(decode_share_record(&rec[..20]).is_err());
        let mut bad = rec.to_vec();
        bad[0] = 9;
        assert!(decode_share_record(&bad).is_err());
    }

    /// Every scratch name, under a 64-digit epoch change, is a valid state-store key.
    #[tokio::test]
    async fn scratch_names_are_valid_store_keys() {
        let a = [0xabu8; 32];
        let (ec, b, c) = ([0xcdu8; 32], [0x07u8; 32], [0x70u8; 32]);
        let st = PqState::open(Arc::new(ace_state_store::MemoryStore::new())).await.unwrap();
        for n in [vss_name(&a, 39), old_vss_name(&b, &a, 39), opening_name(&a, 19), digest_name(&a), keys::dkr_seed_name(&b)] {
            st.put_scratch(&ec, &n, b"x").await.unwrap();
        }
        assert!(opening_name(&a, 3).starts_with(&opening_prefix(&a)));
        assert!(old_vss_name(&b, &a, 0).starts_with(&keys::attempt_prefix(&b)));
        assert!(!old_vss_name(&c, &a, 0).starts_with(&keys::attempt_prefix(&b)));
    }
}
