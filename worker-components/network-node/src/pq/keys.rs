// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Per-epoch secrets (docs/auditor/protocols.md §9.5).
//!
//! **One X-Wing key per worker per epoch change.** When an epoch-change attempt that involves a
//! PQ secret starts (`epoch_change` state AWAIT_KEYS), the maintainer of every node that must
//! take part (`epoch_change::pq_needs_key`: the new committee, plus the old committee if a PQ
//! secret is reshared) samples a fresh 32-byte `epoch_seed`, persists it in the state store, and
//! registers the X-Wing key derived from it with `ace::pq_share_key::register` (a transaction
//! signed by the account key) for the attempt's epoch-change id: the address of the attempt's
//! `epoch_change` session. If the key is in the attempt's key set (recorded on chain when
//! AWAIT_KEYS ends), it receives every share dealt in the epoch change and the DKR masked
//! openings; if the attempt reaches DONE it is the worker's request-envelope key for the whole
//! epoch (`pq_current_epoch_change` of `network::state_view_v1_bcs` names the attempt, and the
//! handlers get its decryption key through the `/secrets` snapshot). Everything else is derived
//! on demand and never stored:
//!
//! | Derived | KDF |
//! |---|---|
//! | the epoch's X-Wing decryption key | `KDF(epoch_seed, "xwing-epoch-dk")` |
//! | dealing seed of DKG VSS session `s` | `KDF(epoch_seed, s)` (32 raw address bytes) |
//! | dealing seed of DKR dual session `s` | `KDF(dkr_seed, s)` |
//!
//! **DKR dealing seed.** A DKR dealer's dual polynomials must die no later than
//! its old share, but `epoch_seed` lives through the epoch it starts. So each attempt has a
//! separate random `dkr_seed`, stored as scratch [`dkr_seed_name`] under the DKR's *old* epoch
//! change (the one whose share it reshares): it is erased with the old share, or with the
//! attempt's other material if the attempt FAILS. It is sampled and persisted before the first
//! dual dealing of the attempt is committed, and only read afterwards.
//!
//! `KDF` is `vss_common::crypto::kdf` (SHA3-256 blocks over BCS(seed) ‖ BCS(dst) ‖ len ‖ idx).
//! Everything inside a dealing (polynomials, mask, salts, and the X-Wing `eseed` per position)
//! is derived from the dealing seed by the VSS backend (pilvi SPEC.md §11.3). There is no
//! separate request key.
//!
//! **Epoch changes.** A seed is stored under the epoch change its key is registered for. Every
//! attempt is a session of its own, so a retry after a FAILED attempt has a new epoch-change id
//! and gets new keys. The key set pins exactly that id. `pq_share_key` registers a (worker,
//! epoch change) pair once, so a node that loses its seed after registering cannot re-register
//! within the attempt: its key is unusable for this epoch change (it does not ACK and its
//! positions are revealed, which `n ≥ t + 2f` tolerates; see the state-loss table in
//! `docs/operators/state-store.md`). It sits out until the next attempt, where it registers a
//! key from a new seed. A node with no key at all registers a bootstrap key for
//! [`BOOTSTRAP_EPOCH_CHANGE`] (no `epoch_change` session has the all-zero address) so it passes
//! `network`'s proposal check; that key is never pinned.
//!
//! **Erasure.** A seed is deleted with everything else stored under its epoch change once the
//! network snapshot no longer shows that epoch change as current, previous (during the buffer
//! window) or running, and at once when it shows the attempt FAILED (`retention::needed`,
//! `PqNode::erase_attempt`).

use super::chain::PqChain;
use super::types::Addr;
use anyhow::{Context, Result};
use ace_state_store::PqState;
use rand::RngCore;
use vss_common::crypto::kdf;
use vss_common::pke_xwing;
use zeroize::Zeroizing;

/// KDF label of the epoch's X-Wing decryption key (wire-formats §11.7).
pub const EPOCH_DK_LABEL: &[u8] = b"xwing-epoch-dk";
/// X-Wing associated-data prefix of a dealing ciphertext.
pub const DEALING_AD_DST: &[u8] = b"ACE-PQVSS-v1/dealing-ct";
/// The epoch change a node's bootstrap key is registered for: the all-zero address, which no
/// `epoch_change` session has, so the key is never pinned or protected.
pub const BOOTSTRAP_EPOCH_CHANGE: Addr = [0u8; 32];

/// Scratch-name prefix of everything attempt `attempt` (an epoch-change id) stores under another
/// epoch change (the old-segment shares `a_j(β_i)` and the `dkr_seed`, both under the DKR's old
/// epoch change), so that a FAILED attempt's material can be found and erased wherever it is.
pub fn attempt_prefix(attempt: &Addr) -> String {
    format!("att/{}/", hex::encode(attempt))
}

/// Scratch name of attempt `attempt`'s `dkr_seed` (stored under the DKR's old epoch change).
pub fn dkr_seed_name(attempt: &Addr) -> String {
    format!("{}dkr-seed", attempt_prefix(attempt))
}

/// The `dkr_seed` of attempt `attempt`, stored under the old epoch change `old`. If absent: with
/// `create`, sample and persist a fresh one first (store before use); without, `None` (lost or
/// never created).
pub async fn dkr_seed(store: &PqState, old: &Addr, attempt: &Addr, create: bool) -> Result<Option<Zeroizing<[u8; 32]>>> {
    let name = dkr_seed_name(attempt);
    if let Some(b) = store.get_scratch(old, &name).await? {
        let mut out = Zeroizing::new([0u8; 32]);
        if b.len() != 32 {
            anyhow::bail!("stored dkr_seed is not 32 bytes");
        }
        out.copy_from_slice(&b);
        return Ok(Some(out));
    }
    if !create {
        return Ok(None);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(seed.as_mut());
    store.put_scratch(old, &name, seed.as_ref()).await.context("persist dkr_seed")?;
    Ok(Some(seed))
}

/// The X-Wing key pair derived from an epoch seed.
pub fn share_keypair(epoch_seed: &[u8; 32]) -> (pke_xwing::EncryptionKey, pke_xwing::DecryptionKey) {
    let dk_seed = Zeroizing::new(kdf(epoch_seed, EPOCH_DK_LABEL, pke_xwing::DECAPSULATION_KEY_BYTES));
    let mut s = Zeroizing::new([0u8; pke_xwing::DECAPSULATION_KEY_BYTES]);
    s.copy_from_slice(&dk_seed);
    pke_xwing::keygen_from_seed(&s)
}

/// Dealing seed of one VSS session: `KDF(seed, session_addr)` with `seed` = the attempt's
/// `epoch_seed` (DKG) or `dkr_seed` (DKR). All randomness of the dealing (polynomials, salts,
/// X-Wing coins) derives from it, so a restarted dealer regenerates byte-identical ciphertexts
/// that still match the on-chain digests.
pub fn dealing_seed(seed: &[u8; 32], session: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let v = Zeroizing::new(kdf(seed, session, 32));
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&v);
    out
}

/// Associated data binding a dealing ciphertext to its session and position.
pub fn dealing_ad(session: &[u8; 32], position: u64) -> Vec<u8> {
    let mut ad = DEALING_AD_DST.to_vec();
    ad.extend_from_slice(session);
    ad.extend_from_slice(&position.to_le_bytes());
    ad
}

/// Load the X-Wing decryption key registered for epoch change `ec` from the store.
pub async fn share_dk(store: &PqState, ec: &Addr) -> Result<Option<pke_xwing::DecryptionKey>> {
    Ok(store.get_epoch_seed(ec).await?.map(|seed| share_keypair(&seed).1))
}

/// Outcome of [`ensure_attempt_key`] / [`ensure_bootstrap_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    /// The key registered for exactly the target epoch change is backed by a seed we hold.
    Existing { epoch_change: Addr },
    /// A key was registered on chain for `epoch_change` (`fresh_seed = false`: a seed persisted
    /// before a crash was registered).
    Registered { epoch_change: Addr, fresh_seed: bool },
    /// The key registered for the target `epoch_change` is not backed by a seed we hold (lost
    /// store), and a pair is registered only once. The node sits the epoch change out as a
    /// recipient.
    Unusable { epoch_change: Addr },
}

/// Make sure this node has a key registered for exactly `ec` (the running attempt; the key set
/// pins nothing else) that is backed by a persisted seed.
///
/// Order is "store before chain": the seed is persisted before the registration transaction, so
/// a crash in between registers the same seed on restart instead of losing it.
pub async fn ensure_attempt_key(chain: &dyn PqChain, store: &PqState, ec: &Addr) -> Result<KeyAction> {
    let me = chain.me();
    let registered = chain.share_keys(&me).await.context("read pq_share_key")?;
    let Some((_, ek)) = registered.iter().find(|(e, _)| e == ec) else {
        return register_key(chain, store, ec).await;
    };
    if let Some(seed) = store.get_epoch_seed(ec).await? {
        if share_keypair(&seed).0 == *ek {
            return Ok(KeyAction::Existing { epoch_change: *ec });
        }
    }
    Ok(KeyAction::Unusable { epoch_change: *ec })
}

/// Register a bootstrap key ([`BOOTSTRAP_EPOCH_CHANGE`]) if this node has no `pq_share_key` at
/// all. `None` if it already has one.
pub async fn ensure_bootstrap_key(chain: &dyn PqChain, store: &PqState) -> Result<Option<KeyAction>> {
    let me = chain.me();
    if !chain.share_keys(&me).await.context("read pq_share_key")?.is_empty() {
        return Ok(None);
    }
    register_key(chain, store, &BOOTSTRAP_EPOCH_CHANGE).await.map(Some)
}

async fn register_key(chain: &dyn PqChain, store: &PqState, ec: &Addr) -> Result<KeyAction> {
    // A seed may already be persisted if we crashed between storing it and registering it.
    if let Some(seed) = store.get_epoch_seed(ec).await? {
        let (ek, _) = share_keypair(&seed);
        chain.register_share_key(ec, &ek).await?;
        return Ok(KeyAction::Registered { epoch_change: *ec, fresh_seed: false });
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(seed.as_mut());
    store.put_epoch_seed(ec, &seed).await.context("persist epoch seed")?;
    let (ek, _) = share_keypair(&seed);
    chain.register_share_key(ec, &ek).await?;
    Ok(KeyAction::Registered { epoch_change: *ec, fresh_seed: true })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivations_are_deterministic_and_separated() {
        let seed = [7u8; 32];
        let (ek1, dk1) = share_keypair(&seed);
        let (ek2, _) = share_keypair(&seed);
        assert_eq!(ek1, ek2);
        assert_ne!(dk1.sk, seed.to_vec());
        assert_ne!(share_keypair(&[8u8; 32]).0, ek1);

        let s1 = dealing_seed(&seed, &[1u8; 32]);
        let s2 = dealing_seed(&seed, &[2u8; 32]);
        assert_ne!(*s1, *s2);
        assert_ne!(&s1[..], &dk1.sk[..]);
        assert_eq!(*s1, *dealing_seed(&seed, &[1u8; 32]));
        assert_ne!(dealing_ad(&[1u8; 32], 0), dealing_ad(&[1u8; 32], 1));
    }

    #[test]
    fn regenerated_dealing_ciphertext_is_byte_identical() {
        let (ek, dk) = share_keypair(&[9u8; 32]);
        let ad = dealing_ad(&[6u8; 32], 2);
        let eseed = [3u8; 64];
        let c1 = pke_xwing::encrypt_derand(&ek, b"opening", &ad, &eseed).unwrap();
        let c2 = pke_xwing::encrypt_derand(&ek, b"opening", &ad, &eseed).unwrap();
        assert_eq!(c1, c2);
        assert_eq!(pke_xwing::decrypt(&dk, &c1, &ad).unwrap(), b"opening");
        assert!(pke_xwing::decrypt(&dk, &c1, &dealing_ad(&[6u8; 32], 3)).is_err());
    }
}
