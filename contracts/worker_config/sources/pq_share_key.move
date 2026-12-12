// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Per-epoch worker X-Wing keys for post-quantum (PQ) secrets.
/// See docs/auditor/protocols.md §9.5 and docs/auditor/wire-formats.md §11.7.
///
/// Each worker has exactly one X-Wing key per epoch. When an epoch-change attempt that involves a
/// PQ secret starts (`ace::epoch_change` state AWAIT_KEYS), every node that must take part (the
/// new committee, plus the old committee if a PQ secret is reshared) samples a fresh
/// `epoch_seed`, derives an X-Wing key pair from it, and registers the public key here under the
/// attempt's label (`key_epoch`, assigned by `ace::network` from a monotonic transition counter,
/// unique per attempt; not the epoch number). When AWAIT_KEYS ends, `ace::epoch_change` records
/// the attempt's key set: the nodes that hold a key under exactly that label. Every PQ VSS
/// session of the attempt pins exactly those keys (`(worker, key_epoch)` names one key), so a
/// later registration changes nothing. That one key receives every PQ share dealt in the
/// transition (`ace::pq_vss` dealers encrypt off chain, point to point, to the pinned key) and
/// the DKR masked openings; if the attempt reaches DONE it is also the worker's request-envelope
/// key for the whole epoch (`ace::network::pq_key_labels` records the active label). Because the
/// decryption key is erased one buffer window after the epoch ends (or at once if the attempt
/// FAILED), recorded ciphertexts stop being decryptable even if the account key later leaks
/// (forward security).
///
/// Authentication: registration is a transaction signed by the worker's account, so the key is
/// bound to the account by the transaction signature; no separate signature field is stored.
///
/// Labels must strictly increase per worker, so a `(worker, key_epoch)` pair always names one
/// key. Attempt labels start at 1; a node that has no key at all may register a bootstrap key
/// under label 0 (needed only to pass `ace::network`'s proposal check; never pinned). u64::MAX is
/// reserved.
///
/// Retention: at most `MAX_RETAINED_KEYS` keys are kept per worker, but `register` never prunes
/// a key whose label is protected. `ace::network` protects the current epoch's label (the active
/// request-envelope key), the previous epoch's (buffer window) and the running attempt's
/// (`set_protected_labels`, gated by a `LabelGuard` that only `@ace` can mint). Keys of failed
/// attempts and older epochs are pruned oldest first.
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
    /// `key_epoch` u64::MAX is reserved (`pq_vss` uses it as the "no key pinned" sentinel).
    const E_RESERVED_KEY_EPOCH: u64 = 4;
    /// Only `@ace` may mint a `LabelGuard`.
    const E_NOT_ACE: u64 = 5;

    /// Keys retained per worker: the current epoch's (request-envelope key), the previous
    /// epoch's (buffer window), the running attempt's, plus one spare. Protected labels (see
    /// module docs) are never pruned, so failed attempts cannot push the active key out.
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

    /// Labels `register` never prunes (stored at `@ace`, written by `ace::network` through its
    /// `LabelGuard`): the current and previous epochs' labels and the running attempt's.
    struct ProtectedLabels has key {
        labels: vector<u64>,
    }

    /// Capability to write `ProtectedLabels`. Only `@ace` can mint one (`new_label_guard`);
    /// `ace::network` keeps it.
    struct LabelGuard has store, drop {}

    /// Mint a `LabelGuard` (creates `ProtectedLabels` at `@ace` on first use).
    public fun new_label_guard(ace: &signer): LabelGuard {
        assert!(signer::address_of(ace) == @ace, error::permission_denied(E_NOT_ACE));
        if (!exists<ProtectedLabels>(@ace)) {
            move_to(ace, ProtectedLabels { labels: vector[] });
        };
        LabelGuard {}
    }

    /// Replace the protected labels. Label 0 (bootstrap) is never protected.
    public fun set_protected_labels(_guard: &LabelGuard, labels: vector<u64>) acquires ProtectedLabels {
        let labels = labels.filter(|l| *l != 0);
        borrow_global_mut<ProtectedLabels>(@ace).labels = labels;
    }

    #[view]
    /// The labels `register` never prunes (empty before `ace::network` set any).
    public fun protected_labels(): vector<u64> acquires ProtectedLabels {
        if (exists<ProtectedLabels>(@ace)) borrow_global<ProtectedLabels>(@ace).labels else vector[]
    }

    /// Register the share key for `key_epoch`.
    /// `ek_bytes` = BCS `pke::EncryptionKey` = [0x02][ULEB128(1216)][1216B X-Wing pk] (1219 bytes).
    public entry fun register(worker: &signer, key_epoch: u64, ek_bytes: vector<u8>) acquires ShareKeys, ProtectedLabels {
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
        let protected = protected_labels();
        // Prune oldest first, skipping protected labels and the key just registered.
        while (keys.length() > MAX_RETAINED_KEYS) {
            let last = keys.length() - 1;
            let (found, idx) = keys.find(|k| !protected.contains(&k.key_epoch));
            if (!found || idx == last) break;
            keys.remove(idx);
        };
    }

    #[view]
    public fun has_key(worker: address): bool acquires ShareKeys {
        exists<ShareKeys>(worker) && borrow_global<ShareKeys>(worker).keys.length() > 0
    }

    #[view]
    /// Whether the worker has a key registered under exactly `key_epoch`.
    public fun has_key_epoch(worker: address, key_epoch: u64): bool acquires ShareKeys {
        exists<ShareKeys>(worker) && borrow_global<ShareKeys>(worker).keys.any(|k| k.key_epoch == key_epoch)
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
    fun test_register_rotate_prune(worker: &signer) acquires ShareKeys, ProtectedLabels {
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
    fun test_pruned_key_not_found(worker: &signer) acquires ShareKeys, ProtectedLabels {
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
    fun test_key_epoch_must_increase(worker: &signer) acquires ShareKeys, ProtectedLabels {
        register(worker, 3, test_xwing_ek_bytes(1));
        register(worker, 3, test_xwing_ek_bytes(2));
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x10004, location = Self)]
    fun test_reserved_key_epoch(worker: &signer) acquires ShareKeys, ProtectedLabels {
        register(worker, 0xffffffffffffffff, test_xwing_ek_bytes(1));
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x10001, location = Self)]
    fun test_rejects_non_xwing(worker: &signer) acquires ShareKeys, ProtectedLabels {
        let hpke = vector[1u8, 32u8];
        let i = 0;
        while (i < 32) { hpke.push_back(7); i += 1; };
        register(worker, 1, hpke);
    }

    #[test(ace = @0xcafe, worker = @0x123)]
    /// Protected labels (current epoch 2, previous 1, running attempt 7) survive any number of
    /// failed attempts in between; unprotected keys are pruned oldest first.
    fun test_protected_labels_never_pruned(ace: &signer, worker: &signer) acquires ShareKeys, ProtectedLabels {
        let addr = signer::address_of(worker);
        let guard = new_label_guard(ace);
        set_protected_labels(&guard, vector[2, 1, 0]);
        assert!(protected_labels() == vector[2, 1], 0); // label 0 is never protected
        register(worker, 0, test_xwing_ek_bytes(9)); // bootstrap
        register(worker, 1, test_xwing_ek_bytes(1));
        register(worker, 2, test_xwing_ek_bytes(2));
        // Failed attempts 3..6, then the running attempt 7 (protected once it starts).
        register(worker, 3, test_xwing_ek_bytes(3));
        register(worker, 4, test_xwing_ek_bytes(4));
        register(worker, 5, test_xwing_ek_bytes(5));
        set_protected_labels(&guard, vector[2, 1, 7]);
        register(worker, 6, test_xwing_ek_bytes(6));
        register(worker, 7, test_xwing_ek_bytes(7));
        assert!(get_key_bcs(addr, 1) == test_xwing_ek_bytes(1), 1);
        assert!(get_key_bcs(addr, 2) == test_xwing_ek_bytes(2), 2);
        assert!(get_key_bcs(addr, 7) == test_xwing_ek_bytes(7), 3);
        assert!(has_key_epoch(addr, 6) && !has_key_epoch(addr, 5) && !has_key_epoch(addr, 3), 4);
        assert!(!has_key_epoch(addr, 0), 5);
        assert!(borrow_global<ShareKeys>(addr).keys.length() == MAX_RETAINED_KEYS, 6);
        // Attempt 7 reached DONE: current 7, previous 2; label 1 is no longer protected.
        set_protected_labels(&guard, vector[7, 2]);
        register(worker, 8, test_xwing_ek_bytes(8));
        assert!(!has_key_epoch(addr, 1) && has_key_epoch(addr, 2) && has_key_epoch(addr, 7), 7);
        assert!(has_key_epoch(addr, 6) && has_key_epoch(addr, 8), 8);
    }

    #[test(ace = @0xcafe, worker = @0x123)]
    /// Even if every retained key is protected, the new key is kept (the vector grows by one).
    fun test_all_protected_keeps_new_key(ace: &signer, worker: &signer) acquires ShareKeys, ProtectedLabels {
        let addr = signer::address_of(worker);
        let guard = new_label_guard(ace);
        set_protected_labels(&guard, vector[1, 2, 3, 4]);
        range_register(worker, 1, 5);
        assert!(has_key_epoch(addr, 1) && has_key_epoch(addr, 5), 0);
        assert!(borrow_global<ShareKeys>(addr).keys.length() == 5, 1);
    }

    #[test_only]
    fun range_register(worker: &signer, from: u64, to_inclusive: u64) acquires ShareKeys, ProtectedLabels {
        let l = from;
        while (l <= to_inclusive) {
            register(worker, l, test_xwing_ek_bytes((l as u8)));
            l += 1;
        };
    }

    #[test(not_ace = @0x123)]
    #[expected_failure(abort_code = 0x50005, location = Self)]
    fun test_label_guard_only_for_ace(not_ace: &signer) {
        new_label_guard(not_ace);
    }
}
