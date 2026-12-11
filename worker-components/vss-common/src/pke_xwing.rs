// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! PKE scheme 2: X-Wing hybrid KEM + HKDF-SHA256 + ChaCha20-Poly1305 (KEM-DEM).
//!
//! KEM:  X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 + X25519, SHA3-256 combiner
//!       with label `\./` `/^\` (hex `5c2e2f2f5e5c`). Implemented by the RustCrypto
//!       `x-wing` crate; this module adds no KEM math of its own.
//! KDF:  HKDF-SHA256(salt = empty, ikm = X-Wing shared secret, info = [`KDF_INFO`], L = 44)
//!       -> 32-byte AEAD key || 12-byte AEAD nonce.
//! AEAD: ChaCha20-Poly1305 (RFC 8439), caller-supplied associated data.
//!
//! Wire-compatible with `ts-sdk/src/pke/xwing.ts` and `contracts/pke/sources/pke_xwing.move`.
//!
//! BCS layout (no leading scheme byte; the abstract `pke` outer enum prepends it):
//!   EncryptionKey = [ULEB128(1216)] [1216B pk = pk_M(1184) || pk_X(32)]
//!   DecryptionKey = [ULEB128(32)]   [32B X-Wing seed sk]
//!   Ciphertext    = [ULEB128(1120)] [1120B kem_ct = ct_M(1088) || ct_X(32)]
//!                   [ULEB128(len)]  [len B aead_ct = ciphertext || 16B Poly1305 tag]
//!
//! Derandomized encryption ([`encrypt_derand`]) takes the 64-byte X-Wing `eseed`
//! (`eseed[0..32]` = ML-KEM `EncapsDerand` message, `eseed[32..64]` = X25519 ephemeral
//! secret). Identical `(pk, plaintext, ad, eseed)` give byte-identical ciphertexts. The
//! AEAD key and nonce are a function of `(pk, eseed)` only, so **an eseed must never be
//! reused for a different plaintext or AD under the same pk** (that would be AEAD nonce
//! reuse). Callers derive it as `KDF(per-session seed, recipient index)`, where the
//! plaintext is itself a deterministic function of that seed.

use anyhow::{anyhow, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
    ChaCha20Poly1305, Key as AeadKey, Nonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x_wing::{Decapsulate, Decapsulator, KeyExport};

/// X-Wing encapsulation key size (pk_M 1184 || pk_X 32).
pub const ENCAPSULATION_KEY_BYTES: usize = x_wing::ENCAPSULATION_KEY_SIZE; // 1216
/// X-Wing decapsulation key size (32-byte seed, expanded with SHAKE256).
pub const DECAPSULATION_KEY_BYTES: usize = x_wing::DECAPSULATION_KEY_SIZE; // 32
/// X-Wing ciphertext size (ct_M 1088 || ct_X 32).
pub const KEM_CIPHERTEXT_BYTES: usize = x_wing::CIPHERTEXT_SIZE; // 1120
/// Randomness consumed by X-Wing encapsulation (`eseed`).
pub const ENCAPS_SEED_BYTES: usize = x_wing::ENCAPSULATION_RANDOMNESS_SIZE; // 64
/// Poly1305 tag length.
pub const AEAD_TAG_BYTES: usize = 16;

/// HKDF `info` binding the derived key to this exact ciphersuite and ACE.
pub const KDF_INFO: &[u8] = b"ACE/PKE/XWING-HKDF-SHA256-CHACHA20POLY1305/v1";

const AEAD_KEY_BYTES: usize = 32;
const AEAD_NONCE_BYTES: usize = 12;

// ── BCS wire structs ──────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptionKey {
    pub pk: Vec<u8>, // 1216B X-Wing encapsulation key
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptionKey {
    pub sk: Vec<u8>, // 32B X-Wing decapsulation key (seed)
}

impl std::fmt::Debug for DecryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptionKey").finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ciphertext {
    pub kem_ct: Vec<u8>,  // 1120B X-Wing ciphertext
    pub aead_ct: Vec<u8>, // ChaCha20-Poly1305 ciphertext incl. 16B tag
}

fn bcs_decode<T: for<'a> Deserialize<'a>>(data: &[u8], what: &str) -> Result<T> {
    bcs::from_bytes(data).map_err(|e| anyhow!("{} BCS decode: {}", what, e))
}

impl EncryptionKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(self).expect("BCS serialization cannot fail for Vec<u8>")
    }

    /// Decode and fully validate (length + ML-KEM-768 encapsulation-key check, FIPS 203 §7.2).
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let ek: EncryptionKey = bcs_decode(data, "EncryptionKey")?;
        ek.validate()?;
        Ok(ek)
    }

    pub fn validate(&self) -> Result<()> {
        self.to_xwing().map(|_| ())
    }

    fn to_xwing(&self) -> Result<x_wing::EncapsulationKey> {
        if self.pk.len() != ENCAPSULATION_KEY_BYTES {
            return Err(anyhow!(
                "EncryptionKey: pk must be {} bytes, got {}",
                ENCAPSULATION_KEY_BYTES,
                self.pk.len()
            ));
        }
        x_wing::EncapsulationKey::try_from(self.pk.as_slice())
            .map_err(|_| anyhow!("EncryptionKey: invalid X-Wing encapsulation key"))
    }
}

impl DecryptionKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(self).expect("BCS serialization cannot fail for Vec<u8>")
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let dk: DecryptionKey = bcs_decode(data, "DecryptionKey")?;
        dk.seed()?;
        Ok(dk)
    }

    fn seed(&self) -> Result<[u8; DECAPSULATION_KEY_BYTES]> {
        self.sk.as_slice().try_into().map_err(|_| {
            anyhow!(
                "DecryptionKey: sk must be {} bytes, got {}",
                DECAPSULATION_KEY_BYTES,
                self.sk.len()
            )
        })
    }

    fn to_xwing(&self) -> Result<x_wing::DecapsulationKey> {
        Ok(x_wing::DecapsulationKey::from(self.seed()?))
    }
}

impl Ciphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(self).expect("BCS serialization cannot fail for Vec<u8>")
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let ct: Ciphertext = bcs_decode(data, "Ciphertext")?;
        ct.validate()?;
        Ok(ct)
    }

    pub fn validate(&self) -> Result<()> {
        if self.kem_ct.len() != KEM_CIPHERTEXT_BYTES {
            return Err(anyhow!(
                "Ciphertext: kem_ct must be {} bytes, got {}",
                KEM_CIPHERTEXT_BYTES,
                self.kem_ct.len()
            ));
        }
        if self.aead_ct.len() < AEAD_TAG_BYTES {
            return Err(anyhow!(
                "Ciphertext: aead_ct must be >= {} bytes (Poly1305 tag), got {}",
                AEAD_TAG_BYTES,
                self.aead_ct.len()
            ));
        }
        Ok(())
    }
}

// ── KEM layer (draft API) ─────────────────────────────────────────────────────

/// X-Wing `GenerateKeyPairDerand(sk)`: the 32-byte seed *is* the decapsulation key.
/// ACE derives the seed of a worker's per-epoch key as `KDF(epoch_seed, "xwing-epoch-dk")`
/// (`docs/auditor/wire-formats.md` §11.7; `network-node` `pq::keys::share_keypair`).
pub fn keygen_from_seed(seed: &[u8; DECAPSULATION_KEY_BYTES]) -> (EncryptionKey, DecryptionKey) {
    let dk = DecryptionKey { sk: seed.to_vec() };
    let ek = derive_encryption_key(&dk).expect("32-byte seed is always a valid X-Wing sk");
    (ek, dk)
}

/// X-Wing `GenerateKeyPair()` with OS randomness.
pub fn keygen() -> (EncryptionKey, DecryptionKey) {
    let mut seed = [0u8; DECAPSULATION_KEY_BYTES];
    OsRng.fill_bytes(&mut seed);
    keygen_from_seed(&seed)
}

/// Derive the 1216-byte encapsulation key from the 32-byte decapsulation key.
pub fn derive_encryption_key(dk: &DecryptionKey) -> Result<EncryptionKey> {
    let xdk = dk.to_xwing()?;
    Ok(EncryptionKey { pk: xdk.encapsulation_key().to_bytes().to_vec() })
}

/// X-Wing `EncapsulateDerand(pk, eseed)` -> (kem_ct, shared_secret).
pub fn encapsulate_derand(
    ek: &EncryptionKey,
    eseed: &[u8; ENCAPS_SEED_BYTES],
) -> Result<(Vec<u8>, [u8; 32])> {
    let xek = ek.to_xwing()?;
    let (ct, ss) = xek.encapsulate_deterministic(&(*eseed).into());
    Ok((ct.to_vec(), ss.into()))
}

/// X-Wing `Decapsulate(ct, sk)` -> shared_secret.
pub fn decapsulate(dk: &DecryptionKey, kem_ct: &[u8]) -> Result<[u8; 32]> {
    if kem_ct.len() != KEM_CIPHERTEXT_BYTES {
        return Err(anyhow!("kem_ct must be {} bytes, got {}", KEM_CIPHERTEXT_BYTES, kem_ct.len()));
    }
    let xdk = dk.to_xwing()?;
    let ct = x_wing::Ciphertext::try_from(kem_ct).map_err(|_| anyhow!("kem_ct length"))?;
    Ok(xdk.decapsulate(&ct).into())
}

// ── PKE layer (KEM-DEM) ───────────────────────────────────────────────────────

fn derive_aead(ss: &[u8; 32]) -> (ChaCha20Poly1305, [u8; AEAD_NONCE_BYTES]) {
    let hk = Hkdf::<Sha256>::new(None, ss);
    let mut okm = [0u8; AEAD_KEY_BYTES + AEAD_NONCE_BYTES];
    hk.expand(KDF_INFO, &mut okm).expect("44 <= 255*32");
    let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(&okm[..AEAD_KEY_BYTES]));
    let mut nonce = [0u8; AEAD_NONCE_BYTES];
    nonce.copy_from_slice(&okm[AEAD_KEY_BYTES..]);
    (cipher, nonce)
}

/// Deterministic encryption with caller-supplied 64-byte X-Wing `eseed`. See module docs
/// for the uniqueness requirement on `eseed`.
pub fn encrypt_derand(
    ek: &EncryptionKey,
    plaintext: &[u8],
    ad: &[u8],
    eseed: &[u8; ENCAPS_SEED_BYTES],
) -> Result<Ciphertext> {
    let (kem_ct, ss) = encapsulate_derand(ek, eseed)?;
    let (cipher, nonce) = derive_aead(&ss);
    let aead_ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: ad })
        .map_err(|_| anyhow!("ChaCha20-Poly1305 seal failed"))?;
    Ok(Ciphertext { kem_ct, aead_ct })
}

/// Randomized encryption (fresh 64-byte eseed from the OS RNG).
pub fn encrypt(ek: &EncryptionKey, plaintext: &[u8], ad: &[u8]) -> Result<Ciphertext> {
    let mut eseed = [0u8; ENCAPS_SEED_BYTES];
    OsRng.fill_bytes(&mut eseed);
    encrypt_derand(ek, plaintext, ad, &eseed)
}

pub fn decrypt(dk: &DecryptionKey, ct: &Ciphertext, ad: &[u8]) -> Result<Vec<u8>> {
    ct.validate()?;
    let ss = decapsulate(dk, &ct.kem_ct)?;
    let (cipher, nonce) = derive_aead(&ss);
    cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct.aead_ct, aad: ad })
        .map_err(|_| anyhow!("X-Wing PKE decryption failed: AEAD tag mismatch"))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const DRAFT_VECTORS: &str = include_str!("../../../test-fixtures/xwing-kem-draft-vectors.json");
    const CROSS_IMPL: &str = include_str!("../../../test-fixtures/xwing-pke-cross-impl.json");

    fn hx(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap()).unwrap()
    }

    /// Official KATs from draft-connolly-cfrg-xwing-kem-11 Appendix C.
    #[test]
    fn draft_kem_test_vectors() {
        let fx: Value = serde_json::from_str(DRAFT_VECTORS).unwrap();
        let vecs = fx["vectors"].as_array().unwrap();
        assert_eq!(vecs.len(), 3);
        for v in vecs {
            let seed: [u8; 32] = hx(&v["seed"]).try_into().unwrap();
            let (ek, dk) = keygen_from_seed(&seed);
            assert_eq!(dk.sk, hx(&v["sk"]));
            assert_eq!(ek.pk, hx(&v["pk"]));
            let eseed: [u8; 64] = hx(&v["eseed"]).try_into().unwrap();
            let (ct, ss) = encapsulate_derand(&ek, &eseed).unwrap();
            assert_eq!(ct, hx(&v["ct"]));
            assert_eq!(ss.to_vec(), hx(&v["ss"]));
            assert_eq!(decapsulate(&dk, &ct).unwrap(), ss);
        }
    }

    /// Cross-language fixtures: TS and Rust must agree byte-for-byte on derand encryption,
    /// and each must decrypt the other's randomized ciphertexts.
    #[test]
    fn cross_impl_fixtures() {
        let fx: Value = serde_json::from_str(CROSS_IMPL).unwrap();
        let seed: [u8; 32] = hx(&fx["seed"]).try_into().unwrap();
        let (ek, dk) = keygen_from_seed(&seed);
        assert_eq!(ek.to_bytes(), hx(&fx["encryption_key_inner_hex"]));
        assert_eq!(dk.to_bytes(), hx(&fx["decryption_key_inner_hex"]));
        for case in fx["derand_cases"].as_array().unwrap() {
            let pt = hx(&case["plaintext_hex"]);
            let ad = hx(&case["ad_hex"]);
            let eseed: [u8; 64] = hx(&case["eseed_hex"]).try_into().unwrap();
            let ct = encrypt_derand(&ek, &pt, &ad, &eseed).unwrap();
            assert_eq!(ct.to_bytes(), hx(&case["ciphertext_inner_hex"]), "{}", case["name"]);
            assert_eq!(decrypt(&dk, &ct, &ad).unwrap(), pt);
        }
        for key in ["typescript_randomized", "rust_randomized"] {
            let case = &fx[key];
            let ct = Ciphertext::from_bytes(&hx(&case["ciphertext_inner_hex"])).unwrap();
            let got = decrypt(&dk, &ct, &hx(&case["ad_hex"])).unwrap();
            assert_eq!(got, hx(&case["plaintext_hex"]), "{}", key);
        }
    }

    #[test]
    fn round_trip_and_ad() {
        let (ek, dk) = keygen();
        let ct = encrypt(&ek, b"hello x-wing", b"ctx-A").unwrap();
        assert_eq!(decrypt(&dk, &ct, b"ctx-A").unwrap(), b"hello x-wing");
        assert!(decrypt(&dk, &ct, b"ctx-B").is_err());
        assert!(decrypt(&dk, &ct, b"").is_err());
        let empty = encrypt(&ek, b"", b"").unwrap();
        assert_eq!(empty.aead_ct.len(), AEAD_TAG_BYTES);
        assert_eq!(decrypt(&dk, &empty, b"").unwrap(), b"");
    }

    #[test]
    fn derand_is_deterministic_and_randomized_is_not() {
        let (ek, dk) = keygen_from_seed(&[7u8; 32]);
        let eseed = [9u8; 64];
        let a = encrypt_derand(&ek, b"share", b"ad", &eseed).unwrap();
        let b = encrypt_derand(&ek, b"share", b"ad", &eseed).unwrap();
        assert_eq!(a.to_bytes(), b.to_bytes());
        let mut eseed2 = eseed;
        eseed2[63] ^= 1; // X25519 half
        let c = encrypt_derand(&ek, b"share", b"ad", &eseed2).unwrap();
        assert_ne!(a.kem_ct, c.kem_ct);
        let mut eseed3 = eseed;
        eseed3[0] ^= 1; // ML-KEM half
        let d = encrypt_derand(&ek, b"share", b"ad", &eseed3).unwrap();
        assert_ne!(a.kem_ct[..1088], d.kem_ct[..1088]);
        assert_eq!(decrypt(&dk, &c, b"ad").unwrap(), b"share");
        assert_eq!(decrypt(&dk, &d, b"ad").unwrap(), b"share");
        let r1 = encrypt(&ek, b"share", b"ad").unwrap();
        let r2 = encrypt(&ek, b"share", b"ad").unwrap();
        assert_ne!(r1, r2);
    }

    #[test]
    fn tamper_and_wrong_key_rejected() {
        let (ek, dk) = keygen();
        let ct = encrypt(&ek, b"secret", b"").unwrap();
        for i in [0usize, 1087, 1088, 1119] {
            let mut bad = ct.clone();
            bad.kem_ct[i] ^= 1;
            assert!(decrypt(&dk, &bad, b"").is_err(), "kem_ct[{}]", i);
        }
        let mut bad = ct.clone();
        bad.aead_ct[0] ^= 1;
        assert!(decrypt(&dk, &bad, b"").is_err());
        let (_, wrong) = keygen();
        assert!(decrypt(&wrong, &ct, b"").is_err());
    }

    #[test]
    fn bcs_layout_and_validation() {
        let (ek, dk) = keygen();
        let ekb = ek.to_bytes();
        assert_eq!(ekb.len(), 2 + 1216);
        assert_eq!(&ekb[..2], &[0xc0, 0x09]); // ULEB128(1216)
        assert_eq!(EncryptionKey::from_bytes(&ekb).unwrap(), ek);
        let mut trailing = ekb.clone();
        trailing.push(0);
        assert!(EncryptionKey::from_bytes(&trailing).is_err());
        // Wrong pk length.
        let short = EncryptionKey { pk: vec![0u8; 1215] }.to_bytes();
        assert!(EncryptionKey::from_bytes(&short).is_err());
        // ML-KEM modulus check: a coefficient encoding >= q (0xfff) must be rejected.
        let mut bad_pk = ek.clone();
        bad_pk.pk[0] = 0xff;
        bad_pk.pk[1] |= 0x0f;
        assert!(EncryptionKey::from_bytes(&bad_pk.to_bytes()).is_err());
        assert!(encrypt(&bad_pk, b"x", b"").is_err());

        let dkb = dk.to_bytes();
        assert_eq!(dkb.len(), 33);
        assert_eq!(DecryptionKey::from_bytes(&dkb).unwrap(), dk);
        assert!(DecryptionKey::from_bytes(&DecryptionKey { sk: vec![1; 31] }.to_bytes()).is_err());

        let ct = encrypt(&ek, b"xyzzy", b"").unwrap();
        let ctb = ct.to_bytes();
        // ULEB128(1120)=2B + 1120 + ULEB128(21)=1B + 5 + 16
        assert_eq!(ctb.len(), 2 + 1120 + 1 + 5 + 16);
        assert_eq!(&ctb[..2], &[0xe0, 0x08]);
        assert_eq!(Ciphertext::from_bytes(&ctb).unwrap(), ct);
        let bad_ct = Ciphertext { kem_ct: vec![0; 1119], aead_ct: vec![0; 16] };
        assert!(Ciphertext::from_bytes(&bad_ct.to_bytes()).is_err());
        let bad_ct = Ciphertext { kem_ct: vec![0; 1120], aead_ct: vec![0; 15] };
        assert!(Ciphertext::from_bytes(&bad_ct.to_bytes()).is_err());
    }

    /// Rewrites the Rust-produced fields of `test-fixtures/xwing-pke-cross-impl.json`
    /// (keys, derand ciphertexts, `rust_randomized`). `typescript_randomized` is produced by
    /// `ts-sdk/tests/pke_xwing.test.ts` (`XWING_FIXTURE_REGEN=1`).
    ///   cargo test -p vss-common regenerate_rust_fixture -- --ignored
    #[test]
    #[ignore]
    fn regenerate_rust_fixture() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-fixtures/xwing-pke-cross-impl.json");
        let mut fx: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let seed: [u8; 32] = hx(&fx["seed"]).try_into().unwrap();
        let (ek, dk) = keygen_from_seed(&seed);
        fx["encryption_key_inner_hex"] = Value::from(hex::encode(ek.to_bytes()));
        fx["decryption_key_inner_hex"] = Value::from(hex::encode(dk.to_bytes()));
        for case in fx["derand_cases"].as_array_mut().unwrap() {
            if case["name"].as_str().unwrap().starts_with("300-byte") {
                let pt: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
                case["plaintext_hex"] = Value::from(hex::encode(pt));
            }
            let pt = hx(&case["plaintext_hex"]);
            let ad = hx(&case["ad_hex"]);
            let eseed: [u8; 64] = hx(&case["eseed_hex"]).try_into().unwrap();
            let ct = encrypt_derand(&ek, &pt, &ad, &eseed).unwrap();
            case["ciphertext_inner_hex"] = Value::from(hex::encode(ct.to_bytes()));
        }
        let pt = b"rust randomized -> typescript";
        let ad = b"ace-xwing-fixture/rust";
        let ct = encrypt(&ek, pt, ad).unwrap();
        fx["rust_randomized"]["plaintext_hex"] = Value::from(hex::encode(pt));
        fx["rust_randomized"]["ad_hex"] = Value::from(hex::encode(ad));
        fx["rust_randomized"]["ciphertext_inner_hex"] = Value::from(hex::encode(ct.to_bytes()));
        std::fs::write(path, serde_json::to_string_pretty(&fx).unwrap() + "\n").unwrap();
    }

    /// cargo test -p vss-common --release bench_xwing -- --ignored --nocapture
    #[test]
    #[ignore]
    fn bench_xwing() {
        use std::time::Instant;
        const ITERS: u32 = 500;
        let t = Instant::now();
        for _ in 0..ITERS {
            let _ = keygen();
        }
        let per = t.elapsed().as_secs_f64() * 1e3 / ITERS as f64;
        println!("keygen:      {:8.3} ms", per);
        let (ek, dk) = keygen();
        let pt = vec![0xa5u8; 4096];
        let t = Instant::now();
        for _ in 0..ITERS {
            let _ = encrypt(&ek, &pt, b"").unwrap();
        }
        let per = t.elapsed().as_secs_f64() * 1e3 / ITERS as f64;
        println!("encrypt 4KB: {:8.3} ms", per);
        let ct = encrypt(&ek, &pt, b"").unwrap();
        let t = Instant::now();
        for _ in 0..ITERS {
            let _ = decrypt(&dk, &ct, b"").unwrap();
        }
        let per = t.elapsed().as_secs_f64() * 1e3 / ITERS as f64;
        println!("decrypt 4KB: {:8.3} ms", per);
    }
}
