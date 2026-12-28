// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! What a node keeps of the sessions it takes part in, and where (protocols.md §6).
//!
//! Material is addressed by role and session, `<role>/<session>/<item>` (`ace_state_store::Role`):
//! a protocol reads another's by session address, and no key says which epoch an item belongs to.
//! Whoever starts a protocol gives it [`Tags`]; the protocol writes the one that fits an item as
//! the `tag` of the directory, and the maintainer erases directories by tag (`retention`). No
//! protocol erases anything.
//!
//! | Item | Where | Tag |
//! |---|---|---|
//! | output share of a DKG or DKR (`0x02 ‖ producing session (32) ‖ usage (8) ‖ pilvi share`) | `shares/<producing session>/my-result` | `new` |
//! | verified share at position `p` of a VSS session | `vss-holders/<session>/vss/<p>` | `new` |
//! | the same, first (old) segment of a dual session | `dvss-1st-holders/<session>/vss/<p>` | `old` |
//! | the same, second (new) segment | `dvss-2nd-holders/<session>/vss/<p>` | `new` |
//! | dealing seed | `vss-dealers/<session>/dealing-seed` | `new` |
//! | the same, of a dual session (an old holder deals) | `dvss-dealers/<session>/dealing-seed` | `old` |
//! | aggregate share of holder `i` of a reconstruction | `recon-players/<recon session>/agg/<i>` | `new` |
//! | reconstructed value | `recon-players/<recon session>/result` | `new` |
//!
//! `new` is the tag of the epoch change the session runs in; `old` is the tag of the epoch it
//! reshares from: what an old holder deals and holds of a DKR is derived from its old share, so
//! it must be erased with it, not with the new epoch.
//!
//! Positions with no key (no key listed in the session) have no ciphertext and nothing stored:
//! their share is recomputed from the public reveal when needed.

use super::chain::{AptosPqChain, PqChain, PqVssSession, VSS_STATE_SUCCESS};
use super::types::{Addr, Segment, VssLayout};
use super::vss::{CommitView, PilviVss, VssParams};
use ace_state_store::{PqState, Role};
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

/// The tags a protocol writes its material with (module docs): `new` for the epoch change it runs
/// in, `old` for the one it reshares from (DKR only).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tags {
    pub new: Option<String>,
    pub old: Option<String>,
}

/// Item of the output share in a [`Role::Shares`] directory.
pub const SHARE_ITEM: &str = "my-result";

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

impl Tags {
    /// Where the dealer of `v` keeps its dealing seed, and the tag it carries.
    pub fn dealer_slot(&self, v: &PqVssSession) -> (Role, Option<&str>) {
        match v.layout {
            VssLayout::Single { .. } => (Role::VssDealers, self.new.as_deref()),
            VssLayout::Dual { .. } => (Role::DvssDealers, self.old.as_deref()),
        }
    }

    /// Where this node keeps its verified share at `position` of `v`, and the tag it carries;
    /// `None` for a position with no key (nothing is stored).
    pub fn holder_slot(&self, v: &PqVssSession, position: usize) -> Result<Option<(Role, Option<&str>)>> {
        match v.s.holder_infos.get(position) {
            None => return Err(anyhow!("position {position} out of range")),
            Some(None) => return Ok(None),
            Some(Some(_)) => {}
        }
        let (segment, _) = v.layout.locate(position).ok_or_else(|| anyhow!("position {position} out of range"))?;
        Ok(Some(match segment {
            Segment::Single => (Role::VssHolders, self.new.as_deref()),
            Segment::Old => (Role::Dvss1stHolders, self.old.as_deref()),
            Segment::New => (Role::Dvss2ndHolders, self.new.as_deref()),
        }))
    }
}

/// Keep `share` as the output of `session`, with the usage mask of its secret.
pub async fn store_share(store: &PqState, tag: Option<&str>, session: &Addr, expected_usage: u64, share: &pilvi::Share) -> Result<()> {
    let record = encode_share_record(session, expected_usage, share);
    store.put_item(Role::Shares, session, tag, SHARE_ITEM, &record).await
}

/// The output share `session` produced for this node.
pub async fn load_share(store: &PqState, session: &Addr) -> Result<Option<ShareRecord>> {
    match store.get_item(Role::Shares, session, SHARE_ITEM).await? {
        None => Ok(None),
        Some(raw) => decode_share_record(&raw).map(Some),
    }
}

/// Whether this node holds the output share of `session`.
pub async fn has_share_from(store: &PqState, session: &Addr) -> Result<bool> {
    Ok(store.get_item(Role::Shares, session, SHARE_ITEM).await?.is_some())
}

/// Epoch changes this node holds a seed or a ledger version of.
pub async fn held_epoch_changes(store: &PqState) -> Result<Vec<Addr>> {
    store.epoch_changes().await
}

/// Erase the epoch seed and ledger version of epoch change `ec`. Returns the number of entries
/// deleted. (Session material is erased by tag, [`erase_tagged`].)
pub async fn erase_attempt(store: &PqState, ec: &Addr) -> Result<usize> {
    let r = store.gc_where(|e| e != ec).await?;
    Ok(r.seeds_deleted.len() + r.ledger_versions_deleted.len())
}

/// Erase every session directory, under any role, whose tag is `tag`. Returns the number of
/// directories erased.
pub async fn erase_tagged(store: &PqState, tag: &str) -> Result<usize> {
    let mut erased = 0;
    for role in Role::ALL {
        for session in store.sessions(role).await? {
            if store.get_tag(role, &session).await?.as_deref() == Some(tag) {
                store.delete_session(role, &session).await?;
                erased += 1;
            }
        }
    }
    Ok(erased)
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
/// dealer revealed it publicly, from chain (then stored with `tags`, unless the position has no
/// key).
pub async fn received_share(chain: &AptosPqChain, store: &PqState, tags: &Tags, v: &PqVssSession, position: usize) -> Result<Option<pilvi::Share>> {
    let slot = tags.holder_slot(v, position)?;
    if let Some((role, _)) = slot {
        if let Some(b) = store.get_item(role, &v.addr, &vss_item(position)).await? {
            return Ok(Some(pilvi::deserialize_share(&b).map_err(|e| anyhow!("stored VSS share: pilvi: {e}"))?));
        }
    }
    if v.s.state_code == VSS_STATE_SUCCESS && v.s.reveal_verified.get(position).copied().unwrap_or(false) {
        let share = revealed_share(chain, v, position).await?;
        if let Some((role, tag)) = slot {
            store.put_item(role, &v.addr, tag, &vss_item(position), &pilvi::serialize_share(&share)).await?;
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
    tags: &Tags,
    sessions: &[Addr],
    position: usize,
) -> Result<Vec<(PqVssSession, Option<pilvi::Share>)>> {
    try_join_all(sessions.iter().map(|a| async move {
        let v = chain.pq_vss(a).await?;
        let s = received_share(chain, store, tags, &v, position).await?;
        Ok::<_, anyhow::Error>((v, s))
    }))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_state_store::{PqState, Role};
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

    #[tokio::test]
    async fn erase_tagged_erases_the_directories_of_that_tag_in_every_role() {
        let st = PqState::open(Arc::new(ace_state_store::MemoryStore::new())).await.unwrap();
        let poly = pilvi::DualPolynomial::from_seed(&[1u8; 32], 2, 1).unwrap();
        let share = poly.eval_old(3).unwrap();
        store_share(&st, Some("ec-a"), &[1u8; 32], 16, &share).await.unwrap();
        store_share(&st, Some("ec-b"), &[2u8; 32], 16, &share).await.unwrap();
        st.put_item(Role::VssHolders, &[3u8; 32], Some("ec-a"), &vss_item(1), b"x").await.unwrap();
        st.put_item(Role::ReconPlayers, &[4u8; 32], None, RECON_RESULT_ITEM, b"y").await.unwrap();
        assert_eq!(erase_tagged(&st, "ec-a").await.unwrap(), 2);
        assert!(!has_share_from(&st, &[1u8; 32]).await.unwrap());
        assert!(has_share_from(&st, &[2u8; 32]).await.unwrap());
        assert!(st.get_item(Role::ReconPlayers, &[4u8; 32], RECON_RESULT_ITEM).await.unwrap().is_some(), "untagged stays");
        assert_eq!(load_share(&st, &[2u8; 32]).await.unwrap().unwrap().expected_usage, 16);
    }

    /// Every item name, under a 64-digit session address, is a valid state-store key.
    #[tokio::test]
    async fn item_names_are_valid_store_keys() {
        let a = [0xabu8; 32];
        let st = PqState::open(Arc::new(ace_state_store::MemoryStore::new())).await.unwrap();
        let items = [vss_item(39), recon_aggregate_item(19), RECON_RESULT_ITEM.to_string(), crate::pq::keys::DEALING_SEED_ITEM.to_string(), SHARE_ITEM.to_string()];
        for item in items {
            st.put_item(Role::Dvss1stHolders, &a, Some("t"), &item, b"x").await.unwrap();
        }
    }
}
