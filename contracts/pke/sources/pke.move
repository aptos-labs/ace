// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// PKE abstract layer — scheme-dispatching enums for encryption keys and ciphertexts.
/// Mirrors ts-sdk/src/pke/index.ts.
///
/// Schemes (the scheme byte equals the enum variant index, so variants are append-only):
///   0 = ElGamal-OTP over Ristretto255       (ace::pke_elgamal_otp_ristretto255)
///   1 = HPKE X25519/HKDF-SHA256/ChaCha20Poly1305 (ace::pke_hpke_x25519_chacha20poly1305)
///   2 = X-Wing + HKDF-SHA256 + ChaCha20Poly1305 (ace::pke_xwing; post-quantum hybrid)
/// Adding a new scheme is an additive change: append a variant here and a sibling module.
module ace::pke {
    use aptos_std::bcs_stream::{Self, BCSStream};
    use ace::pke_elgamal_otp_ristretto255;
    use ace::pke_hpke_x25519_chacha20poly1305;
    use ace::pke_xwing;

    // ── Error codes ──────────────────────────────────────────────────────────

    /// Unknown / unsupported PKE scheme byte.
    const EUNSUPPORTED_SCHEME: u64 = 1;
    /// Trailing bytes after deserialization.
    const ETRAILING_BYTES: u64 = 2;

    // ── Scheme constants ─────────────────────────────────────────────────────

    const SCHEME_ELGAMAL_OTP_RISTRETTO255: u8 = 0;
    const SCHEME_HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305: u8 = 1;
    const SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305: u8 = 2;

    // ── Outer enum types ─────────────────────────────────────────────────────

    /// Wire: [u8 scheme] [inner EncryptionKey bytes]
    enum EncryptionKey has copy, drop, store {
        ElGamalOtpRistretto255(pke_elgamal_otp_ristretto255::EncryptionKey),
        HpkeX25519ChaCha20Poly1305(pke_hpke_x25519_chacha20poly1305::EncryptionKey),
        XWing(pke_xwing::EncryptionKey),
    }

    /// Wire: [u8 scheme] [inner Ciphertext bytes]
    enum Ciphertext has copy, drop, store {
        ElGamalOtpRistretto255(pke_elgamal_otp_ristretto255::Ciphertext),
        HpkeX25519ChaCha20Poly1305(pke_hpke_x25519_chacha20poly1305::Ciphertext),
        XWing(pke_xwing::Ciphertext),
    }

    // ── Public scheme constants ───────────────────────────────────────────────

    public fun scheme_elgamal_otp_ristretto255(): u8 {
        SCHEME_ELGAMAL_OTP_RISTRETTO255
    }

    public fun scheme_hpke_x25519_chacha20poly1305(): u8 {
        SCHEME_HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305
    }

    public fun scheme_xwing(): u8 {
        SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305
    }

    // ── EncryptionKey parse ───────────────────────────────────────────────────

    /// Parse an `EncryptionKey` from a BCS stream (reads the leading scheme byte).
    public fun deserialize_enc_key(stream: &mut BCSStream): EncryptionKey {
        let scheme = bcs_stream::deserialize_u8(stream);
        if (scheme == SCHEME_ELGAMAL_OTP_RISTRETTO255) {
            EncryptionKey::ElGamalOtpRistretto255(
                pke_elgamal_otp_ristretto255::deserialize_enc_key(stream)
            )
        } else if (scheme == SCHEME_HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305) {
            EncryptionKey::HpkeX25519ChaCha20Poly1305(
                pke_hpke_x25519_chacha20poly1305::deserialize_enc_key(stream)
            )
        } else if (scheme == SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305) {
            EncryptionKey::XWing(pke_xwing::deserialize_enc_key(stream))
        } else {
            abort EUNSUPPORTED_SCHEME
        }
    }

    /// Parse an `EncryptionKey` from standalone bytes.
    public fun enc_key_from_bytes(data: vector<u8>): EncryptionKey {
        let stream = bcs_stream::new(data);
        let ek = deserialize_enc_key(&mut stream);
        assert!(!bcs_stream::has_remaining(&mut stream), ETRAILING_BYTES);
        ek
    }

    // ── EncryptionKey accessors ───────────────────────────────────────────────

    /// Return the scheme byte of an `EncryptionKey`.
    public fun get_enc_key_scheme(ek: &EncryptionKey): u8 {
        match (ek) {
            EncryptionKey::ElGamalOtpRistretto255(_) => SCHEME_ELGAMAL_OTP_RISTRETTO255,
            EncryptionKey::HpkeX25519ChaCha20Poly1305(_) => SCHEME_HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305,
            EncryptionKey::XWing(_) => SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305,
        }
    }

    /// Downcast an `EncryptionKey` to its `ElGamalOtpRistretto255` inner type.
    /// Aborts with `EUNSUPPORTED_SCHEME` if the variant does not match.
    public fun enc_key_as_elgamal_otp_ristretto255(ek: EncryptionKey): pke_elgamal_otp_ristretto255::EncryptionKey {
        match (ek) {
            EncryptionKey::ElGamalOtpRistretto255(inner) => inner,
            EncryptionKey::HpkeX25519ChaCha20Poly1305(_) => abort EUNSUPPORTED_SCHEME,
            EncryptionKey::XWing(_) => abort EUNSUPPORTED_SCHEME,
        }
    }

    /// Downcast an `EncryptionKey` to its `HpkeX25519ChaCha20Poly1305` inner type.
    /// Aborts with `EUNSUPPORTED_SCHEME` if the variant does not match.
    public fun enc_key_as_hpke_x25519_chacha20poly1305(ek: EncryptionKey): pke_hpke_x25519_chacha20poly1305::EncryptionKey {
        match (ek) {
            EncryptionKey::HpkeX25519ChaCha20Poly1305(inner) => inner,
            EncryptionKey::ElGamalOtpRistretto255(_) => abort EUNSUPPORTED_SCHEME,
            EncryptionKey::XWing(_) => abort EUNSUPPORTED_SCHEME,
        }
    }

    /// Downcast an `EncryptionKey` to its `XWing` inner type.
    /// Aborts with `EUNSUPPORTED_SCHEME` if the variant does not match.
    public fun enc_key_as_xwing(ek: EncryptionKey): pke_xwing::EncryptionKey {
        match (ek) {
            EncryptionKey::XWing(inner) => inner,
            _ => abort EUNSUPPORTED_SCHEME,
        }
    }

    // ── Ciphertext parse ──────────────────────────────────────────────────────

    /// Parse a `Ciphertext` from a BCS stream (reads the leading scheme byte).
    public fun deserialize_ciphertext(stream: &mut BCSStream): Ciphertext {
        let scheme = bcs_stream::deserialize_u8(stream);
        if (scheme == SCHEME_ELGAMAL_OTP_RISTRETTO255) {
            Ciphertext::ElGamalOtpRistretto255(
                pke_elgamal_otp_ristretto255::deserialize_ciphertext(stream)
            )
        } else if (scheme == SCHEME_HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305) {
            Ciphertext::HpkeX25519ChaCha20Poly1305(
                pke_hpke_x25519_chacha20poly1305::deserialize_ciphertext(stream)
            )
        } else if (scheme == SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305) {
            Ciphertext::XWing(pke_xwing::deserialize_ciphertext(stream))
        } else {
            abort EUNSUPPORTED_SCHEME
        }
    }

    /// Parse a `Ciphertext` from standalone bytes.
    public fun ciphertext_from_bytes(data: vector<u8>): Ciphertext {
        let stream = bcs_stream::new(data);
        let ct = deserialize_ciphertext(&mut stream);
        assert!(!bcs_stream::has_remaining(&mut stream), ETRAILING_BYTES);
        ct
    }

    // ── Ciphertext accessors ──────────────────────────────────────────────────

    /// Return the scheme byte of a `Ciphertext`.
    public fun get_ciphertext_scheme(ct: &Ciphertext): u8 {
        match (ct) {
            Ciphertext::ElGamalOtpRistretto255(_) => SCHEME_ELGAMAL_OTP_RISTRETTO255,
            Ciphertext::HpkeX25519ChaCha20Poly1305(_) => SCHEME_HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305,
            Ciphertext::XWing(_) => SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305,
        }
    }

    /// Downcast a `Ciphertext` to its `ElGamalOtpRistretto255` inner type.
    /// Aborts with `EUNSUPPORTED_SCHEME` if the variant does not match.
    public fun ciphertext_as_elgamal_otp_ristretto255(ct: Ciphertext): pke_elgamal_otp_ristretto255::Ciphertext {
        match (ct) {
            Ciphertext::ElGamalOtpRistretto255(inner) => inner,
            Ciphertext::HpkeX25519ChaCha20Poly1305(_) => abort EUNSUPPORTED_SCHEME,
            Ciphertext::XWing(_) => abort EUNSUPPORTED_SCHEME,
        }
    }

    /// Downcast a `Ciphertext` to its `HpkeX25519ChaCha20Poly1305` inner type.
    /// Aborts with `EUNSUPPORTED_SCHEME` if the variant does not match.
    public fun ciphertext_as_hpke_x25519_chacha20poly1305(ct: Ciphertext): pke_hpke_x25519_chacha20poly1305::Ciphertext {
        match (ct) {
            Ciphertext::HpkeX25519ChaCha20Poly1305(inner) => inner,
            Ciphertext::ElGamalOtpRistretto255(_) => abort EUNSUPPORTED_SCHEME,
            Ciphertext::XWing(_) => abort EUNSUPPORTED_SCHEME,
        }
    }

    /// Downcast a `Ciphertext` to its `XWing` inner type.
    /// Aborts with `EUNSUPPORTED_SCHEME` if the variant does not match.
    public fun ciphertext_as_xwing(ct: Ciphertext): pke_xwing::Ciphertext {
        match (ct) {
            Ciphertext::XWing(inner) => inner,
            _ => abort EUNSUPPORTED_SCHEME,
        }
    }

    // ── Tests ─────────────────────────────────────────────────────────────────
    //
    // Golden bytes from ts-sdk/tests/pke.test.ts (outer format, including scheme byte).

    // Golden ciphertext: GOLDEN_CIPHERTEXT_BYTES (117 bytes, scheme=0x00).
    const GOLDEN_CIPHERTEXT: vector<u8> = x"002014c7926d76823e4a63b1af4b5b3e95dae3c64d05cf977e9d2a15a0111f06d4622056c0e7f44b3421bd93e1f418768db5f034eae6b1cf1bc005e24cd1d04c5b821c10bd77c200e653658f9dd719653744eb9e20e36a274f7710a9c9448afbfe5857a0f2478ee0f21f4cd27cdadcbbc9b45e9090";

    // Golden enc key: GOLDEN_ENC_KEY_HEX (67 bytes, scheme=0x00).
    const GOLDEN_ENC_KEY: vector<u8> = x"0020f84e5c1c19630f29093c84052819f02bc2158dbad8590e9121fa4c59d20e1741209e441d841f1c37c7104a3eb43f51447306c8cb2294cc6ac1be23f32f23c72b71";

    #[test]
    fun test_ciphertext_from_bytes_golden() {
        let ct = ciphertext_from_bytes(GOLDEN_CIPHERTEXT);
        assert!(get_ciphertext_scheme(&ct) == SCHEME_ELGAMAL_OTP_RISTRETTO255, 1);
        let (_, _, sym_ciph, mac) = pke_elgamal_otp_ristretto255::unpack_ciphertext(
            ciphertext_as_elgamal_otp_ristretto255(ct)
        );
        assert!(sym_ciph.length() == 16, 2); // "golden-plaintext" (16 bytes)
        assert!(mac.length() == 32, 3);
    }

    #[test]
    #[expected_failure]
    fun test_ciphertext_trailing_bytes_rejected() {
        let bad = GOLDEN_CIPHERTEXT;
        bad.push_back(0x00);
        ciphertext_from_bytes(bad);
    }

    #[test]
    #[expected_failure(abort_code = EUNSUPPORTED_SCHEME)]
    fun test_ciphertext_unknown_scheme_rejected() {
        // Use scheme byte 0xff which is not assigned to any scheme.
        let bad = x"ff2014c7926d76823e4a63b1af4b5b3e95dae3c64d05cf977e9d2a15a0111f06d4622056c0e7f44b3421bd93e1f418768db5f034eae6b1cf1bc005e24cd1d04c5b821c10bd77c200e653658f9dd719653744eb9e20e36a274f7710a9c9448afbfe5857a0f2478ee0f21f4cd27cdadcbbc9b45e9090";
        ciphertext_from_bytes(bad);
    }

    #[test]
    fun test_enc_key_from_bytes_golden() {
        let ek = enc_key_from_bytes(GOLDEN_ENC_KEY);
        assert!(get_enc_key_scheme(&ek) == SCHEME_ELGAMAL_OTP_RISTRETTO255, 1);
        // Verify round-trip by checking the inner type is accessible
        let _ = enc_key_as_elgamal_otp_ristretto255(ek);
    }

    #[test]
    #[expected_failure]
    fun test_enc_key_trailing_bytes_rejected() {
        let bad = GOLDEN_ENC_KEY;
        bad.push_back(0x00);
        enc_key_from_bytes(bad);
    }

    #[test]
    #[expected_failure(abort_code = EUNSUPPORTED_SCHEME)]
    fun test_enc_key_unknown_scheme_rejected() {
        // Use scheme byte 0xff which is not assigned to any scheme.
        let bad = x"ff20f84e5c1c19630f29093c84052819f02bc2158dbad8590e9121fa4c59d20e1741209e441d841f1c37c7104a3eb43f51447306c8cb2294cc6ac1be23f32f23c72b71";
        enc_key_from_bytes(bad);
    }
    // ── Scheme 2 (X-Wing) tests ──────────────────────────────────────────────

    #[test_only]
    fun with_scheme(scheme: u8, inner: vector<u8>): vector<u8> {
        let out = vector[scheme];
        out.append(inner);
        out
    }

    #[test_only]
    /// A valid X-Wing `EncryptionKey` encoding for other packages' tests; `tweak` alters the
    /// last byte, so different tweaks give different keys.
    public fun test_xwing_ek_bytes(tweak: u8): vector<u8> {
        let out = with_scheme(2, pke_xwing::golden_enc_key_inner());
        let last = out.length() - 1;
        out[last] = out[last] ^ tweak;
        out
    }

    #[test]
    fun test_xwing_enc_key_outer_round_trip() {
        let bytes = with_scheme(2, pke_xwing::golden_enc_key_inner());
        let ek = enc_key_from_bytes(bytes);
        assert!(get_enc_key_scheme(&ek) == SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305, 1);
        assert!(scheme_xwing() == 2, 2);
        // BCS of the enum is exactly [0x02][inner] (variant index 2 == scheme byte).
        assert!(std::bcs::to_bytes(&ek) == bytes, 3);
        let pk = pke_xwing::unpack_enc_key(enc_key_as_xwing(ek));
        assert!(pk.length() == 1216, 4);
    }

    #[test]
    fun test_xwing_ciphertext_outer_round_trip() {
        let bytes = with_scheme(2, pke_xwing::golden_ct_empty_inner());
        let ct = ciphertext_from_bytes(bytes);
        assert!(get_ciphertext_scheme(&ct) == SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305, 1);
        assert!(std::bcs::to_bytes(&ct) == bytes, 2);
        let (kem_ct, aead_ct) = pke_xwing::unpack_ciphertext(ciphertext_as_xwing(ct));
        assert!(kem_ct.length() == 1120, 3);
        assert!(aead_ct.length() == 16, 4);
    }

    #[test]
    #[expected_failure(abort_code = EUNSUPPORTED_SCHEME)]
    fun test_xwing_enc_key_wrong_downcast() {
        let ek = enc_key_from_bytes(with_scheme(2, pke_xwing::golden_enc_key_inner()));
        enc_key_as_hpke_x25519_chacha20poly1305(ek);
    }

    #[test]
    #[expected_failure(abort_code = EUNSUPPORTED_SCHEME)]
    fun test_elgamal_enc_key_not_xwing() {
        enc_key_as_xwing(enc_key_from_bytes(GOLDEN_ENC_KEY));
    }

    #[test]
    #[expected_failure(abort_code = EUNSUPPORTED_SCHEME)]
    fun test_xwing_ciphertext_wrong_downcast() {
        let ct = ciphertext_from_bytes(with_scheme(2, pke_xwing::golden_ct_empty_inner()));
        ciphertext_as_elgamal_otp_ristretto255(ct);
    }

    #[test]
    #[expected_failure(abort_code = ETRAILING_BYTES)]
    fun test_xwing_enc_key_trailing_rejected() {
        let bytes = with_scheme(2, pke_xwing::golden_enc_key_inner());
        bytes.push_back(0);
        enc_key_from_bytes(bytes);
    }

    #[test]
    #[expected_failure(abort_code = EUNSUPPORTED_SCHEME)]
    fun test_scheme_3_still_unsupported() {
        enc_key_from_bytes(with_scheme(3, pke_xwing::golden_enc_key_inner()));
    }
}
