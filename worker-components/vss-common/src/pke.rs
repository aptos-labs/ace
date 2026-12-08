// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! PKE types mirroring `ts-sdk/src/pke/index.ts` and `contracts/pke/sources/pke.move`.
//!
//! `EncryptionKey` and `Ciphertext` are serde-derived enums. BCS encodes an enum as
//! `[ULEB128 variant tag][variant fields...]`; for tags 0/1 the ULEB128 is a single
//! byte, so the on-wire format matches `[scheme byte][inner]` exactly. Adding a new
//! scheme is one new variant + one match arm — no per-scheme size table, no manual
//! byte-walking.

use anyhow::{anyhow, Result};
use curve25519_dalek::{ristretto::CompressedRistretto, Scalar};
use serde::{Deserialize, Serialize};

use crate::pke_hpke_x25519_chacha20poly1305 as hpke_scheme;
use crate::pke_xwing as xwing_scheme;

pub const SCHEME_ELGAMAL_OTP_RISTRETTO255: u8 = 0;
pub const SCHEME_HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305: u8 = 1;
/// X-Wing (ML-KEM-768 + X25519) + HKDF-SHA256 + ChaCha20-Poly1305. See `pke_xwing`.
pub const SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305: u8 = 2;

// ── EncryptionKey ─────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum EncryptionKey {
    ElGamalOtpRistretto255(ElGamalOtpRistretto255EncKey),
    HpkeX25519ChaCha20Poly1305(hpke_scheme::EncryptionKey),
    /// Tag 2. Appended; never reorder variants (BCS tag = declaration index).
    XWing(xwing_scheme::EncryptionKey),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ElGamalOtpRistretto255EncKey {
    pub enc_base: Vec<u8>,     // 32 bytes
    pub public_point: Vec<u8>, // 32 bytes
}

// ── Ciphertext ────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Ciphertext {
    ElGamalOtpRistretto255(ElGamalOtpRistretto255Ciphertext),
    HpkeX25519ChaCha20Poly1305(hpke_scheme::Ciphertext),
    /// Tag 2. Appended; never reorder variants (BCS tag = declaration index).
    XWing(xwing_scheme::Ciphertext),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ElGamalOtpRistretto255Ciphertext {
    pub c0: Vec<u8>,       // 32 bytes
    pub c1: Vec<u8>,       // 32 bytes
    pub sym_ciph: Vec<u8>,
    pub mac: Vec<u8>,      // 32 bytes
}

// ── PKE decrypt ───────────────────────────────────────────────────────────────

/// Decrypt a `Ciphertext` using the given decryption key. `dk_bytes` is the wire-format
/// decryption key (`[scheme byte][inner BCS]`); the leading scheme byte must match `ct`.
pub fn pke_decrypt(dk_bytes: &[u8], ct: &Ciphertext) -> Result<Vec<u8>> {
    if dk_bytes.is_empty() {
        return Err(anyhow!("empty decryption-key bytes"));
    }
    match ct {
        Ciphertext::ElGamalOtpRistretto255(inner) => {
            if dk_bytes[0] != SCHEME_ELGAMAL_OTP_RISTRETTO255 {
                return Err(anyhow!(
                    "PKE scheme mismatch: dk={}, ct=ElGamalOtpRistretto255",
                    dk_bytes[0]
                ));
            }
            elgamal_otp_ristretto255_decrypt(dk_bytes, inner)
        }
        Ciphertext::HpkeX25519ChaCha20Poly1305(inner) => {
            if dk_bytes[0] != SCHEME_HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305 {
                return Err(anyhow!(
                    "PKE scheme mismatch: dk={}, ct=HpkeX25519ChaCha20Poly1305",
                    dk_bytes[0]
                ));
            }
            let dk = hpke_scheme::DecryptionKey::from_bytes(&dk_bytes[1..])?;
            hpke_scheme::decrypt(&dk, inner, b"")
        }
        Ciphertext::XWing(inner) => {
            if dk_bytes[0] != SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305 {
                return Err(anyhow!("PKE scheme mismatch: dk={}, ct=XWing", dk_bytes[0]));
            }
            let dk = xwing_scheme::DecryptionKey::from_bytes(&dk_bytes[1..])?;
            xwing_scheme::decrypt(&dk, inner, b"")
        }
    }
}

/// Decrypt a ciphertext from its on-wire BCS bytes.
pub fn pke_decrypt_bytes(dk_bytes: &[u8], ct_bytes: &[u8]) -> Result<Vec<u8>> {
    let ct: Ciphertext = bcs::from_bytes(ct_bytes)
        .map_err(|e| anyhow!("pke_decrypt_bytes: BCS parse: {}", e))?;
    pke_decrypt(dk_bytes, &ct)
}

/// Decrypt the ElGamal-OTP-Ristretto255 variant.
///
/// `dk_bytes` format: `[0x00 scheme][0x20 ULEB128(32)][32B encBase][0x20 ULEB128(32)][32B privateScalar]` — 67 bytes
/// (matches `pke.DecryptionKey.toBytes()` from the TypeScript SDK).
/// Decryption only uses `privateScalar` (bytes [35..67]).
fn elgamal_otp_ristretto255_decrypt(
    dk_bytes: &[u8],
    ct: &ElGamalOtpRistretto255Ciphertext,
) -> Result<Vec<u8>> {
    if dk_bytes.len() < 67 || dk_bytes[0] != SCHEME_ELGAMAL_OTP_RISTRETTO255 {
        return Err(anyhow!("invalid dk format (expected 67 bytes with scheme 0x00)"));
    }
    // privateScalar is at bytes[35..67]; bytes[2..34] is encBase (not needed for decryption)
    let dk = Scalar::from_canonical_bytes(
        dk_bytes[35..67].try_into().map_err(|_| anyhow!("dk scalar slice wrong length"))?,
    )
    .into_option()
    .ok_or_else(|| anyhow!("invalid dk scalar"))?;

    let c0_arr: [u8; 32] = ct.c0.as_slice().try_into().map_err(|_| anyhow!("c0 must be 32 bytes"))?;
    let c1_arr: [u8; 32] = ct.c1.as_slice().try_into().map_err(|_| anyhow!("c1 must be 32 bytes"))?;
    let mac_arr: [u8; 32] = ct.mac.as_slice().try_into().map_err(|_| anyhow!("mac must be 32 bytes"))?;

    let c0_pt = CompressedRistretto(c0_arr)
        .decompress()
        .ok_or_else(|| anyhow!("c0 not a valid Ristretto point"))?;
    let c1_pt = CompressedRistretto(c1_arr)
        .decompress()
        .ok_or_else(|| anyhow!("c1 not a valid Ristretto point"))?;

    // ephemeral = c1 - dk * c0
    let ephemeral = c1_pt - dk * c0_pt;
    let mut seed = vec![0x20u8]; // ULEB128(32)
    seed.extend_from_slice(&ephemeral.compress().to_bytes());

    // HMAC verify
    let hmac_key_vec = crate::crypto::kdf(&seed, b"HMAC/ELGAMAL_OTP_RISTRETTO255", 32);
    let hmac_key: [u8; 32] = hmac_key_vec.try_into().unwrap();
    let expected_mac = crate::crypto::hmac_sha3_256(&hmac_key, &ct.sym_ciph);
    if expected_mac != mac_arr {
        return Err(anyhow!("PKE decryption failed: HMAC mismatch"));
    }

    // Decrypt
    let otp = crate::crypto::kdf(&seed, b"OTP/ELGAMAL_OTP_RISTRETTO255", ct.sym_ciph.len());
    Ok(otp.iter().zip(ct.sym_ciph.iter()).map(|(a, b)| a ^ b).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CROSS_IMPL: &str = include_str!("../../../test-fixtures/xwing-pke-cross-impl.json");

    #[test]
    fn xwing_outer_enum_tag_and_dispatch() {
        let fx: serde_json::Value = serde_json::from_str(CROSS_IMPL).unwrap();
        let hx = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();

        // EncryptionKey: [0x02][inner]
        let mut ek_outer = vec![SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305];
        ek_outer.extend(hx(&fx["encryption_key_inner_hex"]));
        let ek: EncryptionKey = bcs::from_bytes(&ek_outer).unwrap();
        assert!(matches!(ek, EncryptionKey::XWing(_)));
        assert_eq!(bcs::to_bytes(&ek).unwrap(), ek_outer);
        assert_eq!(ek_outer.len(), 1 + 2 + 1216);

        // A derand fixture ciphertext decrypts via the generic dispatcher.
        let case = &fx["derand_cases"][1];
        let mut ct_outer = vec![SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305];
        ct_outer.extend(hx(&case["ciphertext_inner_hex"]));
        let mut dk_bytes = vec![SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305];
        dk_bytes.extend(hx(&fx["decryption_key_inner_hex"]));
        // The generic dispatcher binds no AD; the fixture case uses AD, so it must fail here
        // and succeed through the scheme module with the right AD.
        assert!(pke_decrypt_bytes(&dk_bytes, &ct_outer).is_err());
        let ct: Ciphertext = bcs::from_bytes(&ct_outer).unwrap();
        let Ciphertext::XWing(inner) = &ct else { panic!("expected XWing variant") };
        let dk = xwing_scheme::DecryptionKey::from_bytes(&dk_bytes[1..]).unwrap();
        assert_eq!(
            xwing_scheme::decrypt(&dk, inner, &hx(&case["ad_hex"])).unwrap(),
            hx(&case["plaintext_hex"])
        );
        let case0 = &fx["derand_cases"][0]; // empty AD
        let mut ct0 = vec![SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305];
        ct0.extend(hx(&case0["ciphertext_inner_hex"]));
        assert_eq!(pke_decrypt_bytes(&dk_bytes, &ct0).unwrap(), hx(&case0["plaintext_hex"]));

        // Scheme mismatch is rejected.
        let mut wrong = dk_bytes.clone();
        wrong[0] = SCHEME_HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305;
        assert!(pke_decrypt_bytes(&wrong, &ct0).is_err());

        // Generic encrypt -> decrypt round trip through the outer enum.
        let ct = crate::crypto::try_pke_encrypt(&ek, b"generic").unwrap();
        assert_eq!(bcs::to_bytes(&ct).unwrap()[0], SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305);
        assert_eq!(pke_decrypt(&dk_bytes, &ct).unwrap(), b"generic");

        // Invalid ML-KEM key: try_pke_encrypt errors instead of panicking.
        if let EncryptionKey::XWing(mut inner) = ek {
            inner.pk[0] = 0xff;
            inner.pk[1] |= 0x0f;
            assert!(crate::crypto::try_pke_encrypt(&EncryptionKey::XWing(inner), b"x").is_err());
        }
    }

    #[test]
    fn legacy_tags_unchanged() {
        let mut hpke = vec![1u8, 0x20];
        hpke.extend([7u8; 32]);
        assert!(matches!(
            bcs::from_bytes::<EncryptionKey>(&hpke).unwrap(),
            EncryptionKey::HpkeX25519ChaCha20Poly1305(_)
        ));
        let mut elg = vec![0u8, 0x20];
        elg.extend([1u8; 32]);
        elg.push(0x20);
        elg.extend([2u8; 32]);
        assert!(matches!(
            bcs::from_bytes::<EncryptionKey>(&elg).unwrap(),
            EncryptionKey::ElGamalOtpRistretto255(_)
        ));
        assert!(bcs::from_bytes::<EncryptionKey>(&[3u8, 0]).is_err());
    }
}
