// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Per-epoch secrets (docs/auditor/protocols.md §6.5).
//!
//! **One X-Wing key per worker per epoch change.** When an epoch-change attempt starts
//! (`epoch_change` state AWAIT_KEYS), the maintainer of every holder of the attempt
//! (`epoch_change::must_register`: the new committee, plus the old committee if a secret is
//! reshared) samples a fresh 32-byte `epoch_seed`, persists it in the state store, and registers
//! the X-Wing key derived from it, together with its endpoint, with
//! `ace::epoch_change::register` (a transaction signed by the account key) on the attempt's
//! session: the attempt's epoch-change id. If it registered before AWAIT_KEYS ended, the key
//! receives every share dealt in the epoch change and the DKR masked openings; if the attempt
//! reaches DONE it is the worker's request-envelope key for the whole epoch (the `epoch_change`
//! field of `network::state_view_bcs` names the attempt, and the handlers get its decryption key
//! through the `/secrets` snapshot). Everything else is derived on demand and never stored:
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
//! **Epoch changes.** A seed is stored under the epoch change its key is registered with. Every
//! attempt is a session of its own, so a retry after a FAILED attempt has a new epoch-change id
//! and collects new registrations. A holder registers once per attempt, so a node that loses
//! its seed after registering cannot re-register within the attempt: its key is unusable for
//! this epoch change (it does not ACK and its positions are revealed, which `n ≥ t + 2f`
//! tolerates; see the state-loss table in `docs/operators/state-store.md`). It sits out until
//! the next attempt, where it registers a key from a new seed.
//!
//! **Erasure.** A seed is deleted with everything else stored under its epoch change once the
//! network snapshot no longer shows that epoch change as current, previous (during the buffer
//! window) or running, and at once when it shows the attempt FAILED (`retention::needed`,
//! `Runtime::erase_attempt`).

use super::chain::{PqChain, Registration};
use super::types::Addr;
use anyhow::{Context, Result};
use ace_state_store::PqState;
use rand::RngCore;
use vss_common::crypto::kdf;
use vss_common::pke_xwing;
use zeroize::Zeroizing;

/// KDF label of the epoch's X-Wing decryption key (wire-formats §5.7).
pub const EPOCH_DK_LABEL: &[u8] = b"xwing-epoch-dk";
/// X-Wing associated-data prefix of a dealing ciphertext.
pub const DEALING_AD_DST: &[u8] = b"ACE-PQVSS-v1/dealing-ct";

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

/// Outcome of [`ensure_attempt_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    /// The key registered with the target epoch change is backed by a seed we hold.
    Existing { epoch_change: Addr },
    /// A registration was submitted for `epoch_change` (`fresh_seed = false`: a seed persisted
    /// before a crash was registered).
    Registered { epoch_change: Addr, fresh_seed: bool },
    /// The key registered with the target `epoch_change` is not backed by a seed we hold (lost
    /// store), and a holder registers only once. The node sits the epoch change out as a
    /// recipient.
    Unusable { epoch_change: Addr },
}

/// Make sure this node is registered with exactly `ec` (the running attempt; the sub-sessions
/// pin nothing else), with a key backed by a persisted seed and with `endpoint`.
///
/// Order is "store before chain": the seed is persisted before the registration transaction, so
/// a crash in between registers the same seed on restart instead of losing it.
pub async fn ensure_attempt_key(chain: &dyn PqChain, store: &PqState, ec: &Addr, endpoint: &str) -> Result<KeyAction> {
    let me = chain.me();
    let mine = chain.registrations(ec).await.context("read registrations")?.into_iter().find(|(h, _)| *h == me);
    let Some((_, Some(reg))) = mine else {
        return register(chain, store, ec, endpoint).await;
    };
    if let Some(seed) = store.get_epoch_seed(ec).await? {
        if share_keypair(&seed).0 == reg.pk {
            return Ok(KeyAction::Existing { epoch_change: *ec });
        }
    }
    Ok(KeyAction::Unusable { epoch_change: *ec })
}

/// The epoch seed stored under `ec`; if there is none, a fresh random one, persisted first.
/// `true`: it was created now. A seed may already be persisted if a node crashed between storing
/// it and registering the key derived from it.
pub async fn ensure_epoch_seed(store: &PqState, ec: &Addr) -> Result<(Zeroizing<[u8; 32]>, bool)> {
    match store.get_epoch_seed(ec).await? {
        Some(seed) => Ok((seed, false)),
        None => {
            let mut seed = Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng.fill_bytes(seed.as_mut());
            store.put_epoch_seed(ec, &seed).await.context("persist epoch seed")?;
            Ok((seed, true))
        }
    }
}

async fn register(chain: &dyn PqChain, store: &PqState, ec: &Addr, endpoint: &str) -> Result<KeyAction> {
    let (seed, fresh_seed) = ensure_epoch_seed(store, ec).await?;
    let (pk, _) = share_keypair(&seed);
    chain.register(ec, &Registration { pk, endpoint: endpoint.to_string() }).await?;
    Ok(KeyAction::Registered { epoch_change: *ec, fresh_seed })
}

/// The X-Wing decryption key of the wire form `pke.DecryptionKey.toBytes()` (`02 ‖ ULEB(32) ‖
/// seed`), as hex.
pub fn xwing_dk_from_wire_hex(hex_str: &str) -> Result<pke_xwing::DecryptionKey> {
    let b = hex::decode(hex_str.trim_start_matches("0x")).context("decryption key is not hex")?;
    match b.split_first() {
        Some((2, rest)) => pke_xwing::DecryptionKey::from_bytes(rest),
        _ => anyhow::bail!("not an X-Wing decryption key (scheme byte 02 expected)"),
    }
}

/// Error unless `info` (what a session lists for a holder) is the key `dk` belongs to.
pub fn check_listed_key(dk: &pke_xwing::DecryptionKey, info: &super::chain::HolderInfo) -> Result<()> {
    if pke_xwing::derive_encryption_key(dk)? != info.xwing_key()? {
        anyhow::bail!("the key this session lists for this node is not the one its seed derives");
    }
    Ok(())
}

/// The decryption key a protocol instance decrypts with: the one it was given (`pke_dk_hex`, the
/// wire form), or else the one the epoch seed stored under `ec` derives. `None`: neither exists
/// (a node that lost its store), so the node cannot receive anything in `ec`.
pub async fn resolve_dk(store: &PqState, ec: &Addr, pke_dk_hex: Option<&str>) -> Result<Option<pke_xwing::DecryptionKey>> {
    match pke_dk_hex {
        Some(h) => xwing_dk_from_wire_hex(h).map(Some),
        None => share_dk(store, ec).await,
    }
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
