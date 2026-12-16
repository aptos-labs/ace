// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Shared constants for ACE worker / protocol packages (epoch status, crypto formats).
///
/// Post-quantum flows do not use a worker key from this module: each worker has exactly one
/// X-Wing key per epoch, registered per epoch-change attempt in `ace::pq_share_key` (it receives
/// the transition's shares and, once the attempt is DONE, serves as the request-envelope key for
/// the epoch; `ace::network::state_view_v1_bcs` names the current epoch change).
module ace::worker_config {
    use std::bcs;
    use std::string::String;
    use ace::pke;

    /// `register_pke_enc_key` (v1) was given a key whose scheme v1 must not carry.
    /// v1 keys are read by clients that predate PKE scheme 2 (X-Wing) and cannot parse it.
    const EV1_SCHEME_NOT_ALLOWED: u64 = 1;

    struct Endpoint has key {
        endpoint: String,
    }

    struct PkeEncryptionKey has key {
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

    public fun has_pke_enc_key(worker: address): bool {
        exists<PkeEncryptionKey>(worker)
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

    // ── Tests ─────────────────────────────────────────────────────────────────

    #[test_only]
    use std::signer;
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
        assert!(get_pke_enc_key_bcs(addr) == bytes, 3);
        assert!(pke::get_enc_key_scheme(&get_pke_enc_key(addr)) == pke::scheme_hpke_x25519_chacha20poly1305(), 4);
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = EV1_SCHEME_NOT_ALLOWED)]
    fun test_v1_rejects_xwing(worker: &signer) {
        register_pke_enc_key(worker, xwing_ek_bytes());
    }
}
