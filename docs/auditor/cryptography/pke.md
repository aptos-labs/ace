# Public-Key Encryption (`pke::*`)

The PKE layer is used to encrypt **VSS share messages** (dealer → recipient) and **decryption-request bodies** (client ↔ worker). Three schemes exist in the codebase, selected by a 1-byte scheme tag:

| Scheme | Tag | Status | Defined |
|--------|-----|--------|---------|
| ElGamal-OTP-Ristretto255 | `0x00` | **test-only** (see below) | `ts-sdk/src/pke/elgamal_otp_ristretto255.ts`, `worker-components/vss-common/src/{pke.rs,crypto.rs}`, `contracts/pke/sources/pke_elgamal_otp_ristretto255.move` |
| HPKE-X25519-HKDF-SHA256-ChaCha20Poly1305 | `0x01` | **production, default** | `ts-sdk/src/pke/hpke_x25519_chacha20poly1305.ts`, `worker-components/vss-common/src/pke_hpke_x25519_chacha20poly1305.rs`, `contracts/pke/sources/pke_hpke_x25519_chacha20poly1305.move` |
| X-Wing-HKDF-SHA256-ChaCha20Poly1305 | `0x02` | **new, not used by any v5 flow** (post-quantum hybrid; see §2) | `ts-sdk/src/pke/xwing.ts`, `worker-components/vss-common/src/pke_xwing.rs`, `contracts/pke/sources/pke_xwing.move` |

> **Audit scope.** Only **scheme `0x01`** is audited. Scheme `0x00` is **test-only** — a hand-rolled ElGamal-in-the-exponent + custom OTP/HMAC DEM construction that has no formal security proof and uses non-standard primitives (notably the 64-byte-block HMAC-SHA3-256 of [`symmetric.md`](./symmetric.md) §2). It is the default of nothing today, used by no example, and referenced only by the regression scenario `scenarios/test-network-protocol-shortpk.ts` and an internal SDK test. Production deployments must use scheme `0x01` for v5 flows. Scheme `0x02` (§2) is in audit scope as a new addition: it is wire-defined and tested, but no v5 flow uses it yet. A follow-up PR may delete scheme `0x00` from the codebase; until then, the BCS decoder still recognizes the discriminant — see [`../wire-formats.md`](../wire-formats.md) §1.1 / §1.2.

## 1. HPKE-X25519-HKDF-SHA256-ChaCha20Poly1305 (scheme `0x01`, default)

[RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) HPKE in **base mode** (no PSK, no auth).

**Ciphersuite.**
```
KemId  = 0x0020   (DHKEM(X25519, HKDF-SHA256))
KdfId  = 0x0001   (HKDF-SHA256)
AeadId = 0x0003   (ChaCha20-Poly1305)
info   = b""       (empty)
aad    = b""       (empty by default; callers do NOT pass AAD)
```

**TS implementation** uses [`@hpke/core`](https://www.npmjs.com/package/@hpke/core) for browser+node WebCrypto-backed primitives (`ts-sdk/src/pke/hpke_x25519_chacha20poly1305.ts`). **Rust implementation** uses [`hpke`](https://docs.rs/hpke/latest/hpke/) crate (`worker-components/vss-common/src/pke_hpke_x25519_chacha20poly1305.rs:19-23`). **Move implementation** is decoder-only (`contracts/pke/sources/pke_hpke_x25519_chacha20poly1305.move`); no on-chain encrypt/decrypt is needed.

**Wire shapes.** Byte layouts for `EncryptionKey`, `DecryptionKey`, and `Ciphertext` (HPKE rows) live in [`../wire-formats.md`](../wire-formats.md) §1.1-§1.3.

**Security.** RFC 9180 base mode is IND-CCA2 under the X25519 GapDH assumption (or qDHI per the analysis in the HPKE RFC) and HKDF/ChaCha20-Poly1305 standard assumptions. ~128-bit security level.

**Caveats / audit notes.**
- AAD is hardcoded empty; callers cannot bind external context to a ciphertext via this layer. The application layer (Aptos full-message signature, Solana txn simulation) provides binding instead.
- Implementations across TS/Rust/Move use **independent** HPKE libraries — wire-compatibility is verified by the round-trip tests in `worker-components/vss-common/src/pke_hpke_x25519_chacha20poly1305.rs:166-307` and `contracts/pke/tests/`.

## 2. X-Wing + HKDF-SHA256 + ChaCha20-Poly1305 (scheme `0x02`, post-quantum hybrid)

A KEM-DEM PKE whose KEM is **X-Wing** ([draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)): ML-KEM-768 + X25519 joined by the SHA3-256 combiner. Added for the post-quantum threshold-PRF work: derive requests and responses, per-epoch share-receiving keys, and point-to-point share transport. **No existing v5 flow switches to it.** Scheme `0x01` stays the default of `keygen()` in every SDK.

**Construction.**
```
KeyGen(seed[32]):        sk = seed                          # X-Wing GenerateKeyPairDerand
                         pk = XWing.pk(sk)                  # 1216 B = pk_M(1184) || pk_X(32)
Enc(pk, m, ad; eseed[64]):
    (kem_ct, ss) = XWing.EncapsulateDerand(pk, eseed)       # kem_ct 1120 B = ct_M(1088) || ct_X(32)
    okm          = HKDF-SHA256(salt = "", ikm = ss,
                               info = "ACE/PKE/XWING-HKDF-SHA256-CHACHA20POLY1305/v1", L = 44)
    key, nonce   = okm[0..32], okm[32..44]
    aead_ct      = ChaCha20-Poly1305.Seal(key, nonce, m, ad)  # = ct || 16 B tag
    return (kem_ct, aead_ct)
Enc(pk, m, ad)          = Enc(pk, m, ad; eseed = random(64))
Dec(sk, (kem_ct, aead_ct), ad):
    ss = XWing.Decapsulate(kem_ct, sk); derive key, nonce as above; ChaCha20-Poly1305.Open
```
- `XWing.*` is exactly the draft. The combiner is `SHA3-256(ss_M || ss_X || ct_X || pk_X || "\./" "/^\")` (label hex `5c2e2f2f5e5c`), and `sk` is expanded with SHAKE256 to 96 bytes. `eseed[0..32]` is the ML-KEM `EncapsDerand` coin and `eseed[32..64]` is the X25519 ephemeral secret.
- **Associated data** is supported and bound by the AEAD. The generic dispatchers (`vss_common::pke::pke_decrypt`, `crypto::{pke_encrypt,try_pke_encrypt}`) pass empty AD. TS `pke.encrypt` / `pke.decrypt` accept an optional `aad`, which only scheme `0x02` honours: a non-empty `aad` with scheme `0x00` or `0x01` throws, so legacy behaviour is unchanged. The scheme modules (`vss_common::pke_xwing`, `ts-sdk` `pke.xwing`) expose the full AD-aware and derandomized API.
- **Nonce.** The AEAD key is fresh per encapsulation, so the nonce comes from the same HKDF output, as in HPKE single-shot.

**Derandomized encryption** (`encrypt_derand` / `encryptDerand`) exists so that a dealer can regenerate byte-identical share ciphertexts from a seed after a restart (each position's `eseed` is derived from the dealing seed, `worker-components/pilvi/SPEC.md` §11.3). The AEAD key and nonce depend only on `(pk, eseed)`. **An `eseed` must therefore never be reused for a different `(m, ad)` under the same `pk`**, or the ChaCha20-Poly1305 nonce repeats. Callers must derive `eseed` from a per-session seed together with the recipient identity, and the plaintext must be a deterministic function of that seed.

**Key validation.** An `EncryptionKey` is fully validated off-chain: the length check plus the FIPS 203 §7.2 ML-KEM-768 encapsulation-key check (every 12-bit coefficient `< q`). Rust (`x-wing`'s `TryKeyInit`) and TS (`xwing.ts` `EncryptionKey` constructor) both reject invalid keys. Move checks lengths only (§1.1 of wire-formats). `try_pke_encrypt` returns an error on an invalid client-supplied X-Wing key. The legacy `pke_encrypt` panics on one, as it already does for malformed ElGamal keys, and network-node response encryption now uses `try_pke_encrypt`. Decapsulation follows draft-11 and **accepts** a non-contributory (all-zero) X25519 share. This is safe because ML-KEM alone keeps the combiner secret; it matches both libraries' defaults.

**Libraries.**

| Layer | Library | Notes |
|-------|---------|-------|
| Rust | [`x-wing` 0.1.1](https://crates.io/crates/x-wing) (RustCrypto/KEMs), on `ml-kem` 0.3.4 and `x25519-dalek` 3.0.0 | KEM only; `encapsulate_deterministic` gives `EncapsulateDerand`. HKDF from `hkdf` 0.12, AEAD from `chacha20poly1305` 0.10 (both already in the tree through `hpke`). `worker-components/vss-common/src/pke_xwing.rs` |
| TS | [`@noble/post-quantum` 0.7.1](https://www.npmjs.com/package/@noble/post-quantum) `ml_kem768_x25519` | `encapsulate(pk, eseed)` gives `EncapsulateDerand`. HKDF from `@noble/hashes`, AEAD from `@noble/ciphers`. `ts-sdk/src/pke/xwing.ts` |
| Move | decoder only | `contracts/pke/sources/pke_xwing.move` |

Neither `x-wing` nor `@noble/post-quantum` had a published third-party audit when this was written. `ml-kem` and noble's ML-KEM follow FIPS 203. Both X-Wing implementations reproduce the draft-11 Appendix C test vectors.

**Security.** X-Wing is IND-CCA2 secure as long as **either** ML-KEM-768 (MLWE) **or** X25519 (strong DH in the ROM) holds, and it is MAL-BIND-K-PK / MAL-BIND-K-CT binding (draft §6). The DEM is a one-time AEAD under an HKDF-derived key, so the KEM-DEM composition is IND-CCA2 (Cramer–Shoup / HPKE-style argument). Target: NIST category 3 (post-quantum) or about 128-bit classical security.

**Wire shapes.** See [`../wire-formats.md`](../wire-formats.md) §1.1-§1.3 and §1.4. Public key = **1219 B** with the scheme byte. Ciphertext overhead = **1139 B + ULEB128(len)** over the plaintext: 1 scheme + 2 + 1120 KEM ct + ULEB(len+16) + 16 tag.

**Tests.**
- Draft KATs: `test-fixtures/xwing-kem-draft-vectors.json`, checked by `pke_xwing::tests::draft_kem_test_vectors` (Rust) and `tests/pke_xwing.test.ts` (TS).
- Cross-language fixtures: `test-fixtures/xwing-pke-cross-impl.json`. Rust and TS derandomized ciphertexts must be byte-identical, and each side decrypts the other's checked-in randomized ciphertext.
- Move golden bytes come from the same fixture (`contracts/pke/sources/pke_xwing.move`, `pke.move`, `worker_config.move`).

**Worker key (`pq_share_key`).** Each worker has exactly one X-Wing key per epoch, registered with `pq_share_key::register(epoch_change, bytes)` for the transition attempt that starts the epoch (`epoch_change` is the attempt's epoch-change id: the address of its `epoch_change` session, not the epoch number; [`../protocols.md`](../protocols.md) §9.5). The key is derived as `keygen_from_seed(KDF(epoch_seed, "xwing-epoch-dk"))` from a fresh random 32-byte `epoch_seed` that the maintainer persists in its state store before registering. During the transition the key receives the PQ DKG/DKR dealings and masked openings; if the attempt reaches DONE, `pq_current_epoch_change` of `network::state_view_v1_bcs()` names it and it is the worker's request-envelope key for the whole epoch (clients must look up the key for that epoch change, not the worker's latest key). Its seed is deleted after the epoch ends and the buffer window passes. If the attempt FAILS, the key is never used for requests, and the node erases its seed (and everything else of that attempt) as soon as it sees the failure; the retry is a new `epoch_change` session and registers a new key for it. There is no separate request key: the former `worker_config::PkeEncryptionKeyV2` was removed. The v1 `PkeEncryptionKey`, which v5 flows keep using, is unchanged except that v1 `register_pke_enc_key` now **rejects** scheme `0x02`: v5 clients and `network::State` readers cannot parse an unknown variant, so a v1 key must stay in `{0x00, 0x01}`.
