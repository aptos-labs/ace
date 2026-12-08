// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! AEAD-at-rest wrapper.
//!
//! * `k_state = HKDF-SHA256(ikm = account_sk (32-byte Ed25519 seed), salt = ∅,
//!   info = "ace-state-v1")`.
//! * Cipher: XChaCha20-Poly1305 with a fresh random 24-byte nonce per `put`
//!   (random nonces are safe at this size; no counter state to persist).
//! * Associated data: the key name, exactly as passed to `put`/`get`. A value
//!   moved to a different key (e.g. epoch 7's share copied over epoch 8's)
//!   fails authentication.
//! * Stored bytes: `0x01 ‖ nonce (24) ‖ ciphertext ‖ tag (16)`. The leading
//!   byte is a format version; any other value is rejected.
//!
//! Keys themselves are **not** encrypted: backends see names like
//! `v1/e/<epoch>/share/<secret_id>`. Secret ids and epochs are public on chain.

use crate::{validate_key, StateStore};
use anyhow::{anyhow, bail, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use std::sync::Arc;
use zeroize::Zeroizing;

/// HKDF `info` for the state-encryption key.
pub const STATE_KEY_INFO: &[u8] = b"ace-state-v1";

const FORMAT_V1: u8 = 0x01;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// `k_state = KDF(account_sk, "ace-state-v1")`. `account_sk` is the raw
/// 32-byte Ed25519 secret seed (not hex).
pub fn derive_state_key(account_sk: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if account_sk.len() != 32 {
        bail!("account secret key must be 32 bytes, got {}", account_sk.len());
    }
    let hk = Hkdf::<Sha256>::new(None, account_sk);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(STATE_KEY_INFO, out.as_mut())
        .map_err(|_| anyhow!("hkdf expand failed"))?;
    Ok(out)
}

pub struct EncryptedStore {
    inner: Arc<dyn StateStore>,
    cipher: XChaCha20Poly1305,
}

impl EncryptedStore {
    /// Wrap `inner`, deriving `k_state` from the raw account secret seed.
    pub fn from_account_sk(inner: Arc<dyn StateStore>, account_sk: &[u8]) -> Result<Self> {
        let k = derive_state_key(account_sk)?;
        Ok(Self::with_key(inner, &k))
    }

    /// Wrap `inner` with an explicit 32-byte state key.
    pub fn with_key(inner: Arc<dyn StateStore>, key: &[u8; 32]) -> Self {
        EncryptedStore { inner, cipher: XChaCha20Poly1305::new(key.into()) }
    }

    fn seal(&self, key: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = self
            .cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: key.as_bytes() })
            .map_err(|_| anyhow!("state-store encrypt failed"))?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
        out.push(FORMAT_V1);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open(&self, key: &str, stored: &[u8]) -> Result<Vec<u8>> {
        if stored.len() < 1 + NONCE_LEN + TAG_LEN {
            bail!("state-store value for {key:?} is truncated");
        }
        if stored[0] != FORMAT_V1 {
            bail!("state-store value for {key:?} has unknown format version {}", stored[0]);
        }
        let (nonce, ct) = stored[1..].split_at(NONCE_LEN);
        self.cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: key.as_bytes() })
            .map_err(|_| {
                anyhow!(
                    "state-store value for {key:?} failed authentication \
                     (tampered, moved from another key, or wrong account key)"
                )
            })
    }
}

#[async_trait::async_trait]
impl StateStore for EncryptedStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        validate_key(key)?;
        match self.inner.get(key).await? {
            Some(stored) => Ok(Some(self.open(key, &stored)?)),
            None => Ok(None),
        }
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        validate_key(key)?;
        let sealed = self.seal(key, value)?;
        self.inner.put(key, &sealed).await
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryStore;

    const SK: [u8; 32] = [7u8; 32];

    fn setup() -> (Arc<MemoryStore>, EncryptedStore) {
        let mem = Arc::new(MemoryStore::new());
        let enc = EncryptedStore::from_account_sk(mem.clone(), &SK).unwrap();
        (mem, enc)
    }

    #[tokio::test]
    async fn conformance() {
        let (_, enc) = setup();
        crate::conformance::run(&enc, "t").await;
    }

    #[tokio::test]
    async fn ciphertext_at_rest() {
        let (mem, enc) = setup();
        let secret = b"super secret share bytes";
        enc.put("k", secret).await.unwrap();
        let raw = mem.get_raw("k").unwrap();
        assert_eq!(raw.len(), 1 + NONCE_LEN + secret.len() + TAG_LEN);
        assert_eq!(raw[0], FORMAT_V1);
        assert!(!raw.windows(secret.len()).any(|w| w == secret));
        // Fresh nonce per put: same plaintext, different ciphertext.
        enc.put("k", secret).await.unwrap();
        assert_ne!(mem.get_raw("k").unwrap(), raw);
        assert_eq!(enc.get("k").await.unwrap().as_deref(), Some(&secret[..]));
    }

    #[tokio::test]
    async fn tampering_fails() {
        let (mem, enc) = setup();
        enc.put("k", b"value").await.unwrap();
        let good = mem.get_raw("k").unwrap();
        // Flip one bit in every position: version, nonce, ciphertext, tag.
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            mem.put_raw("k", bad);
            assert!(enc.get("k").await.is_err(), "bit flip at byte {i} must fail");
        }
        // Truncation and extension fail.
        mem.put_raw("k", good[..good.len() - 1].to_vec());
        assert!(enc.get("k").await.is_err());
        let mut longer = good.clone();
        longer.push(0);
        mem.put_raw("k", longer);
        assert!(enc.get("k").await.is_err());
        mem.put_raw("k", vec![FORMAT_V1]);
        assert!(enc.get("k").await.is_err());
        // Restoring the original succeeds.
        mem.put_raw("k", good);
        assert_eq!(enc.get("k").await.unwrap().as_deref(), Some(&b"value"[..]));
    }

    #[tokio::test]
    async fn wrong_associated_data_fails() {
        // A value copied to another key name (AD mismatch) must not decrypt.
        let (mem, enc) = setup();
        enc.put("v1/e/00000000000000000007/seed", b"seed-7").await.unwrap();
        let raw = mem.get_raw("v1/e/00000000000000000007/seed").unwrap();
        mem.put_raw("v1/e/00000000000000000008/seed", raw);
        let err = enc.get("v1/e/00000000000000000008/seed").await.unwrap_err();
        assert!(err.to_string().contains("failed authentication"), "{err}");
    }

    #[tokio::test]
    async fn wrong_account_key_fails() {
        let (mem, enc) = setup();
        enc.put("k", b"value").await.unwrap();
        let other = EncryptedStore::from_account_sk(mem.clone(), &[8u8; 32]).unwrap();
        assert!(other.get("k").await.is_err());
    }

    #[test]
    fn kdf_is_deterministic_and_domain_separated() {
        let a = derive_state_key(&SK).unwrap();
        let b = derive_state_key(&SK).unwrap();
        assert_eq!(*a, *b);
        assert_ne!(*a, *derive_state_key(&[8u8; 32]).unwrap());
        assert_ne!(&a[..], &SK[..]);
        // Independent HKDF computation pins the construction.
        let hk = Hkdf::<Sha256>::new(None, &SK);
        let mut expect = [0u8; 32];
        hk.expand(b"ace-state-v1", &mut expect).unwrap();
        assert_eq!(*a, expect);
        assert!(derive_state_key(&[0u8; 31]).is_err());
    }
}
