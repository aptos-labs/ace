// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! What a node keeps of the sessions it takes part in, and where (protocols.md §6).
//!
//! A session's material is keyed by the session itself: the session knows nothing of what contains
//! it. It is scratch under the reserved namespace [`SESSIONS_NS`], named `<session>/<item>`, which
//! no epoch change is. Output shares are keyed by the epoch change (the `epoch_change` field of
//! the DKG or DKR session that produced them), which is what the retention rules erase by.
//!
//! | Item | Where | Erased by |
//! |---|---|---|
//! | final share | `share/<keypair_id>` under the attempt: `0x01 ‖ producing session (32) ‖ pilvi share` | retention (current + previous epoch change kept) |
//! | verified VSS share at position `p` | `<session>/vss/<p>` | the DKG, or the DKR's old holder / new holder, when it is done with it |
//! | dealing seed | `<session>/dealing-seed` | the DKG, or the DKR's old holder, when the dealing phase is over |
//! | aggregate share of holder `i` of a reconstruction | `<recon session>/agg/<i>` | the DKR's old holder, when the DKR is over |
//! | reconstructed value | `<recon session>/result` | as above |
//!
//! Positions with no key (no key listed in the session) have no ciphertext and no scratch: their
//! share is recomputed from the public reveal when needed.

use super::chain::{AptosPqChain, PqChain, PqVssSession, VSS_STATE_SUCCESS};
use super::types::{addr_hex, Addr};
use super::vss::{CommitView, PilviVss, VssParams};
use crate::wlog;
use ace_state_store::PqState;
use anyhow::{anyhow, Result};
use futures::future::try_join_all;
use zeroize::Zeroizing;

/// Version byte of a stored share record.
pub const SHARE_RECORD_VERSION: u8 = 2;

/// A stored share: the session that produced it, the usage mask of its secret (what a request
/// may use it for; fixed when the secret is created), and the share itself.
pub struct ShareRecord {
    pub session: Addr,
    pub expected_usage: u64,
    pub share: pilvi::Share,
}

const SHARE_RECORD_HEADER: usize = 1 + 32 + 8;

/// `0x02 ‖ producing session (32) ‖ expected usage (u64 BE) ‖ pilvi share wire bytes`.
pub fn encode_share_record(session: &Addr, expected_usage: u64, share: &pilvi::Share) -> Zeroizing<Vec<u8>> {
    let body = pilvi::serialize_share(share);
    let mut out = Zeroizing::new(Vec::with_capacity(SHARE_RECORD_HEADER + body.len()));
    out.push(SHARE_RECORD_VERSION);
    out.extend_from_slice(session);
    out.extend_from_slice(&expected_usage.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

pub fn decode_share_record(b: &[u8]) -> Result<ShareRecord> {
    let session = share_record_session(b).ok_or_else(|| anyhow!("malformed share record"))?;
    let expected_usage = u64::from_be_bytes(b[33..SHARE_RECORD_HEADER].try_into().expect("8 bytes"));
    let share = pilvi::deserialize_share(&b[SHARE_RECORD_HEADER..]).map_err(|e| anyhow!("share record: pilvi: {e}"))?;
    Ok(ShareRecord { session, expected_usage, share })
}

fn share_record_session(b: &[u8]) -> Option<Addr> {
    if b.len() < SHARE_RECORD_HEADER || b[0] != SHARE_RECORD_VERSION {
        return None;
    }
    b[1..33].try_into().ok()
}

/// The namespace of the material of sessions: not an epoch change, so retention never touches it.
pub const SESSIONS_NS: Addr = [0u8; 32];

/// Where item `item` of `session` is kept: `(SESSIONS_NS, "<session>/<item>")`.
pub fn session_scratch(session: &Addr, item: &str) -> (Addr, String) {
    (SESSIONS_NS, format!("{}/{item}", hex::encode(session)))
}

/// The verified share of a VSS session at `position`.
pub fn vss_item(position: usize) -> String {
    format!("vss/{position}")
}

pub fn recon_aggregate_item(sender_pos: u64) -> String {
    format!("agg/{sender_pos}")
}

pub const RECON_RESULT_ITEM: &str = "result";

pub fn short(a: &Addr) -> String {
    hex::encode(&a[..4])
}

/// Where this node keeps its verified share at `position` of `v` ([`session_scratch`]);
/// `None` for a position with no key (nothing is stored).
pub fn vss_slot(v: &PqVssSession, position: usize) -> Result<Option<(Addr, String)>> {
    match v.s.holder_infos.get(position) {
        None => Err(anyhow!("position {position} out of range")),
        Some(None) => Ok(None),
        Some(Some(_)) => Ok(Some(session_scratch(&v.addr, &vss_item(position)))),
    }
}

/// Whether the share of `keypair_id` stored under `ec` was produced by `session`.
pub async fn has_share_from(store: &PqState, keypair_id: &str, ec: &Addr, session: &Addr) -> Result<bool> {
    Ok(store
        .get_share(keypair_id, ec)
        .await?
        .and_then(|raw| share_record_session(&raw))
        .is_some_and(|s| s == *session))
}

/// The share of `keypair_id` stored under epoch change `ec`, with its producing session and usage.
pub async fn load_share(store: &PqState, keypair_id: &Addr, ec: &Addr) -> Result<Option<ShareRecord>> {
    match store.get_share(&addr_hex(keypair_id), ec).await? {
        None => Ok(None),
        Some(raw) => decode_share_record(&raw).map(Some),
    }
}

/// Epoch changes this node holds material of: every epoch change with a seed, share or scratch
/// stored under it (not the namespace of sessions).
pub async fn held_epoch_changes(store: &PqState) -> Result<Vec<Addr>> {
    let mut held: Vec<Addr> = store.epoch_changes().await?;
    held.retain(|ns| *ns != SESSIONS_NS);
    held.sort();
    Ok(held)
}

/// Erase everything stored under epoch change `ec` (epoch seed, any share assembled in it, its
/// scratch). Returns the number of store entries deleted.
pub async fn erase_attempt(store: &PqState, ec: &Addr) -> Result<usize> {
    let r = store.gc_where(|e| e != ec).await?;
    Ok(r.seeds_deleted.len() + r.shares_deleted.len() + r.scratch_deleted.len() + r.ledger_versions_deleted.len())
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
pub async fn received_share(chain: &AptosPqChain, store: &PqState, v: &PqVssSession, position: usize) -> Result<Option<pilvi::Share>> {
    let slot = vss_slot(v, position)?;
    if let Some((ns, name)) = &slot {
        if let Some(b) = store.get_scratch(ns, name).await? {
            return Ok(Some(pilvi::deserialize_share(&b).map_err(|e| anyhow!("stored VSS share: pilvi: {e}"))?));
        }
    }
    if v.s.state_code == VSS_STATE_SUCCESS && v.s.reveal_verified.get(position).copied().unwrap_or(false) {
        let share = revealed_share(chain, v, position).await?;
        if let Some((ns, name)) = &slot {
            store.put_scratch(ns, name, &pilvi::serialize_share(&share)).await?;
        }
        return Ok(Some(share));
    }
    Ok(None)
}

/// This node's verified share at `position` of each of `sessions`, read concurrently, in order,
/// with the session state it was read from (`None` where neither stored nor revealed).
pub async fn received_shares(
    chain: &AptosPqChain,
    store: &PqState,
    sessions: &[Addr],
    position: usize,
) -> Result<Vec<(PqVssSession, Option<pilvi::Share>)>> {
    try_join_all(sessions.iter().map(|a| async move {
        let v = chain.pq_vss(a).await?;
        let s = received_share(chain, store, &v, position).await?;
        Ok::<_, anyhow::Error>((v, s))
    }))
    .await
}

/// Delete this node's stored shares in `sessions` at the positions it holds that satisfy `keep`
/// (best effort, logged).
pub async fn erase_received(chain: &AptosPqChain, store: &PqState, sessions: &[Addr], keep: impl Fn(&PqVssSession, usize) -> bool) {
    for v_addr in sessions {
        let v = match chain.pq_vss(v_addr).await {
            Ok(v) => v,
            Err(e) => {
                wlog!("pq: [vss {}] read for cleanup: {:#}", short(v_addr), e);
                continue;
            }
        };
        for p in v.positions_of(&chain.me()).into_iter().filter(|&p| keep(&v, p)) {
            if let Ok(Some((ns, name))) = vss_slot(&v, p) {
                if let Err(e) = store.delete_scratch(&ns, &name).await {
                    wlog!("pq: [vss {}] erase share {p}: {:#}", short(v_addr), e);
                }
            }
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
        let rec = encode_share_record(&[7u8; 32], 0x1234, &s);
        assert_eq!(share_record_session(&rec), Some([7u8; 32]));
        let back = decode_share_record(&rec).unwrap();
        assert_eq!(back.session, [7u8; 32]);
        assert_eq!(back.expected_usage, 0x1234);
        assert!(back.share.ct_eq(&s));
        assert!(decode_share_record(&rec[..20]).is_err());
        let mut bad = rec.to_vec();
        bad[0] = 9;
        assert!(decode_share_record(&bad).is_err());
    }

    /// Every scratch name, under a 64-digit session address, is a valid state-store key.
    #[tokio::test]
    async fn scratch_names_are_valid_store_keys() {
        let a = [0xabu8; 32];
        let st = PqState::open(Arc::new(ace_state_store::MemoryStore::new())).await.unwrap();
        let items = [vss_item(39), recon_aggregate_item(19), RECON_RESULT_ITEM.to_string(), crate::pq::keys::DEALING_SEED_ITEM.to_string()];
        for item in items {
            let (ns, name) = session_scratch(&a, &item);
            st.put_scratch(&ns, &name, b"x").await.unwrap();
        }
    }
}
