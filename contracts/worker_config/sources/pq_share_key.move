// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Per-epoch worker X-Wing keys for post-quantum (PQ) secrets.
/// See docs/proposals/pq-threshold-prf.md §6.6, §8.2.
///
/// Each worker has exactly one X-Wing key per epoch. When an epoch-change attempt that involves a
/// PQ secret starts (`ace::epoch_change` state AWAIT_KEYS), every node of the old and the new
/// committee samples a fresh `epoch_seed`, derives an X-Wing key pair from it, and registers the
/// public key here under the attempt's label (`key_epoch`, assigned by `ace::network` from a
/// monotonic transition counter, unique per attempt; not the epoch number). That one key
/// receives every PQ share dealt in the transition (`ace::pq_vss` dealers encrypt off chain,
/// point to point, to the pinned key) and the DKR masked openings; if the attempt reaches DONE it
/// is also the worker's request-envelope key for the whole epoch (`ace::network::pq_key_labels`
/// records the active label). Because the decryption key is erased one buffer window after the
/// epoch ends, recorded ciphertexts stop being decryptable even if the account key later leaks
/// (forward security).
///
/// Authentication: registration is a transaction signed by the worker's account, so the key is
/// bound to the account by the transaction signature; no separate signature field is stored.
///
/// Labels must strictly increase per worker, so a `(worker, key_epoch)` pair always names one
/// key. Attempt labels start at 1; a node that has no key at all may register a bootstrap key
/// under label 0 (needed only to pass `ace::network`'s proposal check; never pinned). A PQ VSS
/// session pins one label per recipient at creation (only labels >= the attempt's, see
/// `pq_vss::new_session_fresh_keys`), so registering later cannot change the key a dealer must
/// encrypt to. Only the newest `MAX_RETAINED_KEYS` keys are kept. u64::MAX is reserved.
module ace::pq_share_key {
    use std::bcs;
    use std::error;
    use std::signer;
    use ace::pke;

    /// The key is not an X-Wing (PKE scheme 2) key.
    const E_REQUIRES_XWING: u64 = 1;
    /// `key_epoch` is not strictly greater than the worker's latest registered `key_epoch`.
    const E_KEY_EPOCH_NOT_INCREASING: u64 = 2;
    /// The worker has no registered key for the requested `key_epoch`.
    const E_KEY_NOT_FOUND: u64 = 3;
    /// `key_epoch` u64::MAX is reserved (`pq_vss` uses it as the "no fresh key pinned" sentinel).
    const E_RESERVED_KEY_EPOCH: u64 = 4;

    /// Keys retained per worker: the current epoch's (request-envelope key), the previous
    /// epoch's (buffer window), the running attempt's, plus one spare. NOTE: once abandoned
    /// (FAILED) attempts exist, three consecutive failures within one epoch would prune the active
    /// key; pruning must then skip `network::pq_key_labels` current/previous.
    const MAX_RETAINED_KEYS: u64 = 4;

    /// Never registrable; equals `pq_vss::no_key_epoch()`.
    const RESERVED_KEY_EPOCH: u64 = 0xffffffffffffffff;

    struct ShareKey has copy, drop, store {
        key_epoch: u64,
        ek: pke::EncryptionKey,
    }

    /// Ordered by increasing `key_epoch`; the last entry is the latest.
    struct ShareKeys has key {
        keys: vector<ShareKey>,
    }

    /// Register the share key for `key_epoch`.
    /// `ek_bytes` = BCS `pke::EncryptionKey` = [0x02][ULEB128(1216)][1216B X-Wing pk] (1219 bytes).
    public entry fun register(worker: &signer, key_epoch: u64, ek_bytes: vector<u8>) acquires ShareKeys {
        let ek = pke::enc_key_from_bytes(ek_bytes);
        assert!(pke::get_enc_key_scheme(&ek) == pke::scheme_xwing(), error::invalid_argument(E_REQUIRES_XWING));
        assert!(key_epoch != RESERVED_KEY_EPOCH, error::invalid_argument(E_RESERVED_KEY_EPOCH));
        let addr = signer::address_of(worker);
        if (!exists<ShareKeys>(addr)) {
            move_to(worker, ShareKeys { keys: vector[] });
        };
        let keys = &mut borrow_global_mut<ShareKeys>(addr).keys;
        let len = keys.length();
        if (len > 0) {
            assert!(key_epoch > keys[len - 1].key_epoch, error::invalid_argument(E_KEY_EPOCH_NOT_INCREASING));
        };
        keys.push_back(ShareKey { key_epoch, ek });
        if (keys.length() > MAX_RETAINED_KEYS) {
            keys.remove(0);
        };
    }

    #[view]
    public fun has_key(worker: address): bool acquires ShareKeys {
        exists<ShareKeys>(worker) && borrow_global<ShareKeys>(worker).keys.length() > 0
    }

    #[view]
    /// Latest registered `key_epoch`. Aborts if the worker has none.
    public fun latest_key_epoch(worker: address): u64 acquires ShareKeys {
        assert!(has_key(worker), error::not_found(E_KEY_NOT_FOUND));
        let keys = &borrow_global<ShareKeys>(worker).keys;
        keys[keys.length() - 1].key_epoch
    }

    /// The key registered for `key_epoch`. Aborts if absent (never registered or pruned).
    public fun get_key(worker: address, key_epoch: u64): pke::EncryptionKey acquires ShareKeys {
        assert!(exists<ShareKeys>(worker), error::not_found(E_KEY_NOT_FOUND));
        let keys = &borrow_global<ShareKeys>(worker).keys;
        let (found, idx) = keys.find(|k| k.key_epoch == key_epoch);
        assert!(found, error::not_found(E_KEY_NOT_FOUND));
        keys[idx].ek
    }

    #[view]
    /// BCS of the key registered for `key_epoch` (1219 bytes). Aborts if absent.
    public fun get_key_bcs(worker: address, key_epoch: u64): vector<u8> acquires ShareKeys {
        bcs::to_bytes(&get_key(worker, key_epoch))
    }

    #[view]
    /// BCS of all retained keys as `vector<(u64 key_epoch, pke::EncryptionKey)>`.
    public fun get_all_keys_bcs(worker: address): vector<u8> acquires ShareKeys {
        if (!exists<ShareKeys>(worker)) return bcs::to_bytes(&vector<ShareKey>[]);
        bcs::to_bytes(&borrow_global<ShareKeys>(worker).keys)
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    #[test_only]
    use ace::pke_xwing;

    #[test_only]
    /// A valid X-Wing `pke::EncryptionKey` encoding; `tweak` alters the last byte.
    public fun test_xwing_ek_bytes(tweak: u8): vector<u8> {
        let out = vector[2u8];
        out.append(pke_xwing::golden_enc_key_inner());
        let last = out.length() - 1;
        *out.borrow_mut(last) = out[last] ^ tweak;
        out
    }

    #[test(worker = @0x123)]
    fun test_register_rotate_prune(worker: &signer) acquires ShareKeys {
        let addr = signer::address_of(worker);
        assert!(!has_key(addr), 0);
        register(worker, 1, test_xwing_ek_bytes(1));
        assert!(has_key(addr), 1);
        assert!(latest_key_epoch(addr) == 1, 2);
        assert!(get_key_bcs(addr, 1) == test_xwing_ek_bytes(1), 3);
        register(worker, 2, test_xwing_ek_bytes(2));
        register(worker, 5, test_xwing_ek_bytes(5));
        register(worker, 6, test_xwing_ek_bytes(6));
        register(worker, 7, test_xwing_ek_bytes(7));
        assert!(latest_key_epoch(addr) == 7, 4);
        // Epoch 1 was pruned; 2 is the oldest retained.
        assert!(get_key_bcs(addr, 2) == test_xwing_ek_bytes(2), 5);
        assert!(get_key_bcs(addr, 7) == test_xwing_ek_bytes(7), 6);
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x60003, location = Self)]
    fun test_pruned_key_not_found(worker: &signer) acquires ShareKeys {
        let addr = signer::address_of(worker);
        register(worker, 1, test_xwing_ek_bytes(1));
        register(worker, 2, test_xwing_ek_bytes(2));
        register(worker, 3, test_xwing_ek_bytes(3));
        register(worker, 4, test_xwing_ek_bytes(4));
        register(worker, 5, test_xwing_ek_bytes(5));
        get_key(addr, 1);
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x10002, location = Self)]
    fun test_key_epoch_must_increase(worker: &signer) acquires ShareKeys {
        register(worker, 3, test_xwing_ek_bytes(1));
        register(worker, 3, test_xwing_ek_bytes(2));
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x10004, location = Self)]
    fun test_reserved_key_epoch(worker: &signer) acquires ShareKeys {
        register(worker, 0xffffffffffffffff, test_xwing_ek_bytes(1));
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x10001, location = Self)]
    fun test_rejects_non_xwing(worker: &signer) acquires ShareKeys {
        let hpke = vector[1u8, 32u8];
        let i = 0;
        while (i < 32) { hpke.push_back(7); i += 1; };
        register(worker, 1, hpke);
    }
}
