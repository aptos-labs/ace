// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Per-attempt worker X-Wing keys for post-quantum (PQ) secrets.
/// See docs/auditor/protocols.md §9.5 and docs/auditor/wire-formats.md §11.7.
///
/// Each key is registered for one epoch-change attempt, named by its epoch-change id: the address
/// of the attempt's `ace::epoch_change` session object. When an attempt that involves a PQ
/// secret starts (`ace::epoch_change` state AWAIT_KEYS), every node that must take part (the
/// new committee, plus the old committee if a PQ secret is reshared) samples a fresh
/// `epoch_seed`, derives an X-Wing key pair from it, and registers the public key here under the
/// attempt's epoch-change id. When AWAIT_KEYS ends, `ace::epoch_change` records the attempt's key
/// set: the nodes that hold a key for exactly that epoch change. Every PQ VSS session of the
/// attempt pins exactly those keys (`(worker, epoch_change)` names one key), so a later
/// registration changes nothing. That one key receives every PQ share dealt in the transition
/// (`ace::pq_vss` dealers encrypt off chain, point to point, to the pinned key) and the DKR masked
/// openings; if the attempt reaches DONE it is also the worker's request-envelope key for the
/// whole epoch (`ace::network::state_view_v1_bcs` names the current epoch change). Because the
/// decryption key is erased one buffer window after the epoch ends (or once the attempt FAILED),
/// recorded ciphertexts stop being decryptable even if the account key later leaks (forward
/// security).
///
/// Authentication: registration is a transaction signed by the worker's account, so the key is
/// bound to the account by the transaction signature; no separate signature field is stored.
///
/// A `(worker, epoch_change)` pair can be registered once, so it always names one key. A node
/// that has no key at all may register a bootstrap key under `@0x0` (needed only to pass
/// `ace::network`'s proposal check). No object has address 0x0, so the bootstrap key is never
/// pinned by an attempt and never protected.
///
/// Retention: at most `MAX_RETAINED_KEYS` keys are kept per worker, but `register` never prunes
/// a key whose epoch change is protected. `ace::network` protects the current epoch change (the
/// active request-envelope key), the previous one (buffer window) and the running attempt
/// (`set_protected_epoch_changes`, gated by a `RetentionGuard` that only `@ace` can mint). This
/// module cannot read `ace::network` itself (`ace::network` depends on this package), so the
/// protected set is pushed to it. Other keys are pruned oldest first, in registration order.
module ace::pq_share_key {
    use std::bcs;
    use std::error;
    use std::signer;
    use ace::pke;

    /// The key is not an X-Wing (PKE scheme 2) key.
    const E_REQUIRES_XWING: u64 = 1;
    /// The worker already registered a key for this epoch change.
    const E_ALREADY_REGISTERED: u64 = 2;
    /// The worker has no registered key for the requested epoch change.
    const E_KEY_NOT_FOUND: u64 = 3;
    /// Only `@ace` may mint a `RetentionGuard`.
    const E_NOT_ACE: u64 = 5;

    /// Keys retained per worker: the current epoch's (request-envelope key), the previous
    /// epoch's (buffer window), the running attempt's, plus one spare. Protected epoch changes
    /// (see module docs) are never pruned, so failed attempts cannot push the active key out.
    const MAX_RETAINED_KEYS: u64 = 4;

    /// Epoch-change id of the bootstrap key (not tied to any attempt).
    const BOOTSTRAP: address = @0x0;

    struct ShareKey has copy, drop, store {
        epoch_change: address,
        ek: pke::EncryptionKey,
    }

    /// In registration order; the last entry is the latest.
    struct ShareKeys has key {
        keys: vector<ShareKey>,
    }

    /// Epoch changes whose keys `register` never prunes (stored at `@ace`, written by
    /// `ace::network` through its `RetentionGuard`): the current and previous epoch changes and
    /// the running attempt.
    struct ProtectedEpochChanges has key {
        epoch_changes: vector<address>,
    }

    /// Capability to write `ProtectedEpochChanges`. Only `@ace` can mint one
    /// (`new_retention_guard`); `ace::network` keeps it.
    struct RetentionGuard has store, drop {}

    /// Mint a `RetentionGuard` (creates `ProtectedEpochChanges` at `@ace` on first use).
    public fun new_retention_guard(ace: &signer): RetentionGuard {
        assert!(signer::address_of(ace) == @ace, error::permission_denied(E_NOT_ACE));
        if (!exists<ProtectedEpochChanges>(@ace)) {
            move_to(ace, ProtectedEpochChanges { epoch_changes: vector[] });
        };
        RetentionGuard {}
    }

    /// Replace the protected epoch changes. `@0x0` (none / bootstrap) is never protected.
    public fun set_protected_epoch_changes(
        _guard: &RetentionGuard, epoch_changes: vector<address>
    ) acquires ProtectedEpochChanges {
        let epoch_changes = epoch_changes.filter(|ec| *ec != BOOTSTRAP);
        borrow_global_mut<ProtectedEpochChanges>(@ace).epoch_changes = epoch_changes;
    }

    #[view]
    /// The epoch changes whose keys `register` never prunes (empty before `ace::network` set any).
    public fun protected_epoch_changes(): vector<address> acquires ProtectedEpochChanges {
        if (exists<ProtectedEpochChanges>(@ace)) {
            borrow_global<ProtectedEpochChanges>(@ace).epoch_changes
        } else vector[]
    }

    /// Register the share key for `epoch_change` (`@0x0`: bootstrap key).
    /// `ek_bytes` = BCS `pke::EncryptionKey` = [0x02][ULEB128(1216)][1216B X-Wing pk] (1219 bytes).
    public entry fun register(
        worker: &signer, epoch_change: address, ek_bytes: vector<u8>
    ) acquires ShareKeys, ProtectedEpochChanges {
        let ek = pke::enc_key_from_bytes(ek_bytes);
        assert!(pke::get_enc_key_scheme(&ek) == pke::scheme_xwing(), error::invalid_argument(E_REQUIRES_XWING));
        let addr = signer::address_of(worker);
        if (!exists<ShareKeys>(addr)) {
            move_to(worker, ShareKeys { keys: vector[] });
        };
        let keys = &mut borrow_global_mut<ShareKeys>(addr).keys;
        assert!(!keys.any(|k| k.epoch_change == epoch_change), error::invalid_argument(E_ALREADY_REGISTERED));
        keys.push_back(ShareKey { epoch_change, ek });
        let protected = protected_epoch_changes();
        // Prune oldest first, skipping protected epoch changes and the key just registered.
        while (keys.length() > MAX_RETAINED_KEYS) {
            let last = keys.length() - 1;
            let (found, idx) = keys.find(|k| !protected.contains(&k.epoch_change));
            if (!found || idx == last) break;
            keys.remove(idx);
        };
    }

    #[view]
    public fun has_key(worker: address): bool acquires ShareKeys {
        exists<ShareKeys>(worker) && borrow_global<ShareKeys>(worker).keys.length() > 0
    }

    #[view]
    /// Whether the worker has a key registered for exactly `epoch_change`.
    public fun has_key_for(worker: address, epoch_change: address): bool acquires ShareKeys {
        exists<ShareKeys>(worker) && borrow_global<ShareKeys>(worker).keys.any(|k| k.epoch_change == epoch_change)
    }

    #[view]
    /// Epoch change of the latest registered key. Aborts if the worker has none.
    public fun latest_epoch_change(worker: address): address acquires ShareKeys {
        assert!(has_key(worker), error::not_found(E_KEY_NOT_FOUND));
        let keys = &borrow_global<ShareKeys>(worker).keys;
        keys[keys.length() - 1].epoch_change
    }

    /// The key registered for `epoch_change`. Aborts if absent (never registered or pruned).
    public fun get_key(worker: address, epoch_change: address): pke::EncryptionKey acquires ShareKeys {
        assert!(exists<ShareKeys>(worker), error::not_found(E_KEY_NOT_FOUND));
        let keys = &borrow_global<ShareKeys>(worker).keys;
        let (found, idx) = keys.find(|k| k.epoch_change == epoch_change);
        assert!(found, error::not_found(E_KEY_NOT_FOUND));
        keys[idx].ek
    }

    #[view]
    /// BCS of the key registered for `epoch_change` (1219 bytes). Aborts if absent.
    public fun get_key_bcs(worker: address, epoch_change: address): vector<u8> acquires ShareKeys {
        bcs::to_bytes(&get_key(worker, epoch_change))
    }

    #[view]
    /// BCS of all retained keys as `vector<(address epoch_change, pke::EncryptionKey)>`, in
    /// registration order.
    public fun get_all_keys_bcs(worker: address): vector<u8> acquires ShareKeys {
        if (!exists<ShareKeys>(worker)) return bcs::to_bytes(&vector<ShareKey>[]);
        bcs::to_bytes(&borrow_global<ShareKeys>(worker).keys)
    }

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

    #[test_only]
    /// A distinct stand-in epoch-change id for tests (`n > 0`).
    fun ec(n: u8): address {
        let bytes = vector[];
        let i = 0;
        while (i < 31) { bytes.push_back(0xec); i += 1; };
        bytes.push_back(n);
        aptos_std::from_bcs::to_address(bytes)
    }

    #[test(worker = @0x123)]
    fun test_register_rotate_prune(worker: &signer) acquires ShareKeys, ProtectedEpochChanges {
        let addr = signer::address_of(worker);
        assert!(!has_key(addr), 0);
        register(worker, ec(1), test_xwing_ek_bytes(1));
        assert!(has_key(addr), 1);
        assert!(latest_epoch_change(addr) == ec(1), 2);
        assert!(get_key_bcs(addr, ec(1)) == test_xwing_ek_bytes(1), 3);
        // Registration order, not address order, decides what is oldest.
        register(worker, ec(9), test_xwing_ek_bytes(9));
        register(worker, ec(5), test_xwing_ek_bytes(5));
        register(worker, ec(3), test_xwing_ek_bytes(3));
        register(worker, ec(2), test_xwing_ek_bytes(2));
        assert!(latest_epoch_change(addr) == ec(2), 4);
        assert!(!has_key_for(addr, ec(1)), 5);
        assert!(get_key_bcs(addr, ec(9)) == test_xwing_ek_bytes(9), 6);
        assert!(get_key_bcs(addr, ec(2)) == test_xwing_ek_bytes(2), 7);
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x60003, location = Self)]
    fun test_pruned_key_not_found(worker: &signer) acquires ShareKeys, ProtectedEpochChanges {
        let addr = signer::address_of(worker);
        range_register(worker, 1, 5);
        get_key(addr, ec(1));
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x10002, location = Self)]
    fun test_register_once_per_epoch_change(worker: &signer) acquires ShareKeys, ProtectedEpochChanges {
        register(worker, ec(3), test_xwing_ek_bytes(1));
        register(worker, ec(3), test_xwing_ek_bytes(2));
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x10001, location = Self)]
    fun test_rejects_non_xwing(worker: &signer) acquires ShareKeys, ProtectedEpochChanges {
        let hpke = vector[1u8, 32u8];
        let i = 0;
        while (i < 32) { hpke.push_back(7); i += 1; };
        register(worker, ec(1), hpke);
    }

    #[test(ace = @0xcafe, worker = @0x123)]
    /// Protected epoch changes (current 2, previous 1, running attempt 7) survive any number of
    /// failed attempts in between; unprotected keys are pruned oldest first.
    fun test_protected_never_pruned(ace: &signer, worker: &signer) acquires ShareKeys, ProtectedEpochChanges {
        let addr = signer::address_of(worker);
        let guard = new_retention_guard(ace);
        set_protected_epoch_changes(&guard, vector[ec(2), ec(1), @0x0]);
        assert!(protected_epoch_changes() == vector[ec(2), ec(1)], 0); // 0x0 is never protected
        register(worker, @0x0, test_xwing_ek_bytes(9)); // bootstrap
        register(worker, ec(1), test_xwing_ek_bytes(1));
        register(worker, ec(2), test_xwing_ek_bytes(2));
        // Failed attempts 3..6, then the running attempt 7 (protected once it starts).
        range_register(worker, 3, 5);
        set_protected_epoch_changes(&guard, vector[ec(2), ec(1), ec(7)]);
        register(worker, ec(6), test_xwing_ek_bytes(6));
        register(worker, ec(7), test_xwing_ek_bytes(7));
        assert!(get_key_bcs(addr, ec(1)) == test_xwing_ek_bytes(1), 1);
        assert!(get_key_bcs(addr, ec(2)) == test_xwing_ek_bytes(2), 2);
        assert!(get_key_bcs(addr, ec(7)) == test_xwing_ek_bytes(7), 3);
        assert!(has_key_for(addr, ec(6)) && !has_key_for(addr, ec(5)) && !has_key_for(addr, ec(3)), 4);
        assert!(!has_key_for(addr, @0x0), 5);
        assert!(borrow_global<ShareKeys>(addr).keys.length() == MAX_RETAINED_KEYS, 6);
        // Attempt 7 reached DONE: current 7, previous 2; 1 is no longer protected.
        set_protected_epoch_changes(&guard, vector[ec(7), ec(2)]);
        register(worker, ec(8), test_xwing_ek_bytes(8));
        assert!(!has_key_for(addr, ec(1)) && has_key_for(addr, ec(2)) && has_key_for(addr, ec(7)), 7);
        assert!(has_key_for(addr, ec(6)) && has_key_for(addr, ec(8)), 8);
    }

    #[test(ace = @0xcafe, worker = @0x123)]
    /// Even if every retained key is protected, the new key is kept (the vector grows by one).
    fun test_all_protected_keeps_new_key(ace: &signer, worker: &signer) acquires ShareKeys, ProtectedEpochChanges {
        let addr = signer::address_of(worker);
        let guard = new_retention_guard(ace);
        set_protected_epoch_changes(&guard, vector[ec(1), ec(2), ec(3), ec(4)]);
        range_register(worker, 1, 5);
        assert!(has_key_for(addr, ec(1)) && has_key_for(addr, ec(5)), 0);
        assert!(borrow_global<ShareKeys>(addr).keys.length() == 5, 1);
    }

    #[test_only]
    fun range_register(worker: &signer, from: u8, to_inclusive: u8) acquires ShareKeys, ProtectedEpochChanges {
        let n = from;
        while (n <= to_inclusive) {
            register(worker, ec(n), test_xwing_ek_bytes(n));
            n += 1;
        };
    }

    #[test(not_ace = @0x123)]
    #[expected_failure(abort_code = 0x50005, location = Self)]
    fun test_retention_guard_only_for_ace(not_ace: &signer) {
        new_retention_guard(not_ace);
    }
}
