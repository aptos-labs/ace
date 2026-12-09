// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Per-epoch secrets (proposal §8.2).
//!
//! At the start of each epoch the maintainer samples a fresh 32-byte `epoch_seed`, persists it
//! in the state store, and registers the X-Wing share key derived from it with
//! `ace::pq_share_key::register` (a transaction signed by the account key). Everything else is
//! derived on demand and never stored:
//!
//! | Derived | KDF |
//! |---|---|
//! | X-Wing share decryption key | `KDF(epoch_seed, "xwing-share-dk")` |
//! | dealing seed of VSS session `s` | `KDF(epoch_seed, s)` (32 raw address bytes) |
//!
//! `KDF` is `vss_common::crypto::kdf` (SHA3-256 blocks over BCS(seed) ‖ BCS(dst) ‖ len ‖ idx).
//! Everything inside a dealing (polynomials, mask, salts, and the X-Wing `eseed` per position)
//! is derived from the dealing seed by the VSS backend (pilvi SPEC.md §11.3).
//!
//! **Labels.** A seed is stored under its `pq_share_key` *key epoch* label. Normally the label is
//! the network epoch it was generated for. The contract requires labels to strictly increase, so
//! a node that lost its seed mid-epoch registers `latest + 1` instead (§8.3 loss table: "generate
//! a new one and re-register keys"). VSS sessions pin each recipient's label at creation, so a
//! recipient always knows which seed decrypts a dealing, and a dealer derives its dealing seed
//! from the seed of the label pinned at its own position.
//!
//! **Erasure.** Seeds are deleted by `PqState::gc` once their label falls out of the current +
//! previous epoch window, in the same pass as the old shares (seeds sort before shares in the
//! manifest, so a dealer's seed is never kept longer than its old share).

use super::chain::PqChain;
use anyhow::{anyhow, Context, Result};
use ace_state_store::PqState;
use rand::RngCore;
use vss_common::crypto::kdf;
use vss_common::pke_xwing;
use zeroize::Zeroizing;

/// KDF label of the per-epoch X-Wing share decryption key.
pub const SHARE_DK_LABEL: &[u8] = b"xwing-share-dk";
/// X-Wing associated-data prefix of a dealing ciphertext.
pub const DEALING_AD_DST: &[u8] = b"ACE-PQVSS-v1/dealing-ct";

/// The X-Wing share key pair derived from an epoch seed.
pub fn share_keypair(epoch_seed: &[u8; 32]) -> (pke_xwing::EncryptionKey, pke_xwing::DecryptionKey) {
    let dk_seed = Zeroizing::new(kdf(epoch_seed, SHARE_DK_LABEL, pke_xwing::DECAPSULATION_KEY_BYTES));
    let mut s = Zeroizing::new([0u8; pke_xwing::DECAPSULATION_KEY_BYTES]);
    s.copy_from_slice(&dk_seed);
    pke_xwing::keygen_from_seed(&s)
}

/// Dealing seed of one VSS session: `KDF(epoch_seed, session_addr)`. All randomness of the
/// dealing (polynomials, salts, X-Wing coins) derives from it, so a restarted dealer regenerates
/// byte-identical ciphertexts that still match the on-chain digests.
pub fn dealing_seed(epoch_seed: &[u8; 32], session: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let v = Zeroizing::new(kdf(epoch_seed, session, 32));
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

/// Load the share decryption key for `label` from the store.
pub async fn share_dk_for_label(store: &PqState, label: u64) -> Result<Option<pke_xwing::DecryptionKey>> {
    Ok(store.get_epoch_seed(label).await?.map(|seed| share_keypair(&seed).1))
}

/// Outcome of [`ensure_epoch_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    /// A matching seed for the latest registered label already existed.
    Existing { label: u64 },
    /// A seed was (re)registered on chain under `label`.
    Registered { label: u64, fresh_seed: bool },
}

impl KeyAction {
    pub fn label(&self) -> u64 {
        match *self {
            KeyAction::Existing { label } | KeyAction::Registered { label, .. } => label,
        }
    }
}

/// Make sure this node has a persisted epoch seed whose share key is the latest one registered
/// on chain, and that the latest label is at least `epoch`.
///
/// Order is "store before chain": the seed is persisted before the registration transaction, so
/// a crash in between re-registers the same seed on restart instead of losing it.
pub async fn ensure_epoch_key(chain: &dyn PqChain, store: &PqState, epoch: u64) -> Result<KeyAction> {
    let me = chain.me();
    let registered = chain.share_keys(&me).await.context("read pq_share_key")?;
    let latest = registered.last().cloned();

    if let Some((label, ek)) = &latest {
        if *label >= epoch {
            if let Some(seed) = store.get_epoch_seed(*label).await? {
                if share_keypair(&seed).0 == *ek {
                    return Ok(KeyAction::Existing { label: *label });
                }
            }
            // The latest registered key is not backed by a seed we hold (lost store, or a key
            // registered by a different deployment of this account). Labels must increase.
            let label = label
                .checked_add(1)
                .ok_or_else(|| anyhow!("pq_share_key label overflow"))?;
            return register_fresh(chain, store, label).await;
        }
    }

    // Need a key for this epoch. A seed may already be persisted if we crashed between storing
    // it and registering it.
    let label = match &latest {
        Some((l, _)) => epoch.max(l + 1),
        None => epoch,
    };
    if let Some(seed) = store.get_epoch_seed(label).await? {
        let (ek, _) = share_keypair(&seed);
        chain.register_share_key(label, &ek).await?;
        return Ok(KeyAction::Registered { label, fresh_seed: false });
    }
    register_fresh(chain, store, label).await
}

async fn register_fresh(chain: &dyn PqChain, store: &PqState, label: u64) -> Result<KeyAction> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(seed.as_mut());
    store.put_epoch_seed(label, &seed).await.context("persist epoch seed")?;
    let (ek, _) = share_keypair(&seed);
    chain.register_share_key(label, &ek).await?;
    Ok(KeyAction::Registered { label, fresh_seed: true })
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
