// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Shared constants for ACE worker / protocol packages (epoch status, crypto formats).
module ace::worker_config {
    use std::bcs;
    use std::signer;
    use std::string::String;
    use ace::pke;

    /// `register_pke_enc_key` (v1) was given a key whose scheme v1 must not carry.
    /// v1 keys are read by clients that predate PKE scheme 2 (X-Wing) and cannot parse it.
    const EV1_SCHEME_NOT_ALLOWED: u64 = 1;
    /// `register_pke_enc_key_v2` was given a key that is not X-Wing (PKE scheme 2).
    const EV2_REQUIRES_XWING: u64 = 2;

    struct Endpoint has key {
        endpoint: String,
    }

    struct PkeEncryptionKey has key {
        ek: pke::EncryptionKey,
    }

    /// V2 worker encryption key: the worker's X-Wing (PKE scheme 2) request key, used by
    /// post-quantum flows to encrypt requests to the worker. Coexists with the v1
    /// `PkeEncryptionKey`, which keeps serving v5 flows unchanged. Re-registering overwrites
    /// it, so a worker can rotate the key (e.g. once per epoch).
    struct PkeEncryptionKeyV2 has key {
        ek: pke::EncryptionKey,
    }

    public entry fun register_endpoint(worker: &signer, endpoint: String) {
        move_to(worker, Endpoint { endpoint });
    }

    public entry fun register_pke_enc_key(worker: &signer, bytes: vector<u8>) {
        let ek = pke::enc_key_from_bytes(bytes);
        // v1 stays restricted to the v5 schemes so v5 clients can always parse it.
        assert!(
            pke::get_enc_key_scheme(&ek) != pke::scheme_xwing(),
            EV1_SCHEME_NOT_ALLOWED
        );
        move_to(worker, PkeEncryptionKey { ek });
    }

    /// Register or rotate the worker's V2 (X-Wing) encryption key.
    /// `bytes` = BCS `pke::EncryptionKey` = [0x02][ULEB128(1216)][1216B X-Wing pk] (1219 bytes).
    public entry fun register_pke_enc_key_v2(worker: &signer, bytes: vector<u8>) acquires PkeEncryptionKeyV2 {
        let ek = pke::enc_key_from_bytes(bytes);
        assert!(pke::get_enc_key_scheme(&ek) == pke::scheme_xwing(), EV2_REQUIRES_XWING);
        let addr = signer::address_of(worker);
        if (exists<PkeEncryptionKeyV2>(addr)) {
            borrow_global_mut<PkeEncryptionKeyV2>(addr).ek = ek;
        } else {
            move_to(worker, PkeEncryptionKeyV2 { ek });
        }
    }

    public fun has_pke_enc_key(worker: address): bool {
        exists<PkeEncryptionKey>(worker)
    }

    public fun has_pke_enc_key_v2(worker: address): bool {
        exists<PkeEncryptionKeyV2>(worker)
    }

    public fun has_endpoint(worker: address): bool {
        exists<Endpoint>(worker)
    }

    #[view]
    /// Return the worker's registered HTTP endpoint string.
    public fun get_endpoint(worker: address): String acquires Endpoint {
        borrow_global<Endpoint>(worker).endpoint
    }

    #[view]
    /// Return BCS encoding of the worker's PKE encryption key.
    /// Output: [u8 variant=0x00][u8 ULEB128(32)][32B enc_base][u8 ULEB128(32)][32B public_point] = 67 bytes.
    /// Compatible with ts-sdk `pke.EncryptionKey.fromBytes()` and `vss-common` `pke::EncryptionKey::from_bytes()`.
    public fun get_pke_enc_key_bcs(worker: address): vector<u8> acquires PkeEncryptionKey {
        bcs::to_bytes(&borrow_global<PkeEncryptionKey>(worker).ek)
    }

    /// Return the worker's PKE encryption key by value (EncryptionKey has `copy`).
    public fun get_pke_enc_key(worker: address): pke::EncryptionKey acquires PkeEncryptionKey {
        borrow_global<PkeEncryptionKey>(worker).ek
    }

    #[view]
    /// Return BCS encoding of the worker's V2 (X-Wing) encryption key:
    /// [0x02][0xc0 0x09 = ULEB128(1216)][1216B X-Wing pk] = 1219 bytes.
    /// Compatible with ts-sdk `pke.EncryptionKey.fromBytes()` and `vss-common`
    /// `bcs::from_bytes::<pke::EncryptionKey>()`. Aborts if the worker has no V2 key.
    public fun get_pke_enc_key_v2_bcs(worker: address): vector<u8> acquires PkeEncryptionKeyV2 {
        bcs::to_bytes(&borrow_global<PkeEncryptionKeyV2>(worker).ek)
    }

    /// Return the worker's V2 (X-Wing) encryption key by value.
    public fun get_pke_enc_key_v2(worker: address): pke::EncryptionKey acquires PkeEncryptionKeyV2 {
        borrow_global<PkeEncryptionKeyV2>(worker).ek
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    #[test_only]
    use ace::pke_xwing;

    #[test_only]
    fun xwing_ek_bytes(): vector<u8> {
        let out = vector[2u8];
        out.append(pke_xwing::golden_enc_key_inner());
        out
    }

    #[test_only]
    fun hpke_ek_bytes(fill: u8): vector<u8> {
        let out = vector[1u8, 32u8];
        let i = 0;
        while (i < 32) { out.push_back(fill); i = i + 1; };
        out
    }

    #[test(worker = @0x123)]
    fun test_v1_unchanged_for_legacy_scheme(worker: &signer) acquires PkeEncryptionKey {
        let bytes = hpke_ek_bytes(7);
        register_pke_enc_key(worker, bytes);
        let addr = signer::address_of(worker);
        assert!(has_pke_enc_key(addr), 1);
        assert!(!has_pke_enc_key_v2(addr), 2);
        assert!(get_pke_enc_key_bcs(addr) == bytes, 3);
        assert!(pke::get_enc_key_scheme(&get_pke_enc_key(addr)) == pke::scheme_hpke_x25519_chacha20poly1305(), 4);
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = EV1_SCHEME_NOT_ALLOWED)]
    fun test_v1_rejects_xwing(worker: &signer) {
        register_pke_enc_key(worker, xwing_ek_bytes());
    }

    #[test(worker = @0x123)]
    fun test_v2_register_and_read(worker: &signer) acquires PkeEncryptionKey, PkeEncryptionKeyV2 {
        let addr = signer::address_of(worker);
        let v1 = hpke_ek_bytes(9);
        register_pke_enc_key(worker, v1);
        let v2 = xwing_ek_bytes();
        register_pke_enc_key_v2(worker, v2);
        assert!(has_pke_enc_key_v2(addr), 1);
        assert!(get_pke_enc_key_v2_bcs(addr) == v2, 2);
        assert!(get_pke_enc_key_v2_bcs(addr).length() == 1219, 3);
        assert!(pke::get_enc_key_scheme(&get_pke_enc_key_v2(addr)) == pke::scheme_xwing(), 4);
        // v1 coexists, untouched.
        assert!(get_pke_enc_key_bcs(addr) == v1, 5);
    }

    #[test(worker = @0x123)]
    fun test_v2_rotation_overwrites(worker: &signer) acquires PkeEncryptionKeyV2 {
        let addr = signer::address_of(worker);
        register_pke_enc_key_v2(worker, xwing_ek_bytes());
        let rotated = xwing_ek_bytes();
        let last = rotated.length() - 1;
        *rotated.borrow_mut(last) = rotated[last] ^ 0xff; // different X25519 pk byte
        register_pke_enc_key_v2(worker, rotated);
        assert!(get_pke_enc_key_v2_bcs(addr) == rotated, 1);
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = EV2_REQUIRES_XWING)]
    fun test_v2_rejects_legacy_scheme(worker: &signer) acquires PkeEncryptionKeyV2 {
        register_pke_enc_key_v2(worker, hpke_ek_bytes(1));
    }

    #[test(worker = @0x123)]
    #[expected_failure]
    fun test_v2_rejects_malformed(worker: &signer) acquires PkeEncryptionKeyV2 {
        let bytes = xwing_ek_bytes();
        bytes.pop_back();
        register_pke_enc_key_v2(worker, bytes);
    }

    #[test]
    #[expected_failure]
    fun test_v2_get_missing_aborts() acquires PkeEncryptionKeyV2 {
        get_pke_enc_key_v2_bcs(@0x456);
    }
}
