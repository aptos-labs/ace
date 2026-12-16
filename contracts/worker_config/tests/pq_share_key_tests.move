// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// Registration once per (worker, epoch change), pruning around protected epoch changes, and
/// seeding by the version only.
module ace::pq_share_key_tests {
    use std::signer::address_of;
    use aptos_framework::account::create_signer_for_test;
    use ace::pke;
    use ace::pq_share_key::{Self, get_key_bcs, has_key, has_key_for, latest_epoch_change, register, test_xwing_ek_bytes};

    /// A distinct stand-in epoch-change id (`n > 0`).
    fun ec(n: u8): address {
        let bytes = vector[];
        let i = 0;
        while (i < 31) { bytes.push_back(0xec); i += 1; };
        bytes.push_back(n);
        aptos_std::from_bcs::to_address(bytes)
    }

    fun range_register(worker: &signer, from: u8, to_inclusive: u8) {
        let n = from;
        while (n <= to_inclusive) {
            register(worker, ec(n), test_xwing_ek_bytes(n));
            n += 1;
        };
    }

    #[test(worker = @0x123)]
    fun test_register_rotate_prune(worker: &signer) {
        pq_share_key::setup_for_testing();
        let addr = address_of(worker);
        assert!(!has_key(addr), 0);
        register(worker, ec(1), test_xwing_ek_bytes(1));
        assert!(has_key(addr) && latest_epoch_change(addr) == ec(1), 1);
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
    #[expected_failure(abort_code = 0x60003, location = ace::pq_share_key)]
    fun test_pruned_key_not_found(worker: &signer) {
        pq_share_key::setup_for_testing();
        range_register(worker, 1, 5);
        pq_share_key::get_key(address_of(worker), ec(1));
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x10002, location = ace::pq_share_key)]
    fun test_register_once_per_epoch_change(worker: &signer) {
        pq_share_key::setup_for_testing();
        register(worker, ec(3), test_xwing_ek_bytes(1));
        register(worker, ec(3), test_xwing_ek_bytes(2));
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x10004, location = ace::pq_share_key)]
    /// `@0x0` names no epoch change, so no key can be registered for it.
    fun test_no_key_without_epoch_change(worker: &signer) {
        pq_share_key::setup_for_testing();
        register(worker, @0x0, test_xwing_ek_bytes(1));
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_share_key)]
    fun test_rejects_non_xwing(worker: &signer) {
        pq_share_key::setup_for_testing();
        let hpke = vector[1u8, 32u8];
        let i = 0;
        while (i < 32) { hpke.push_back(7); i += 1; };
        register(worker, ec(1), hpke);
    }

    #[test(worker = @0x123)]
    /// Protected epoch changes (current 2, previous 1, running attempt 7) survive any number of
    /// failed attempts in between; unprotected keys are pruned oldest first.
    fun test_protected_never_pruned(worker: &signer) {
        pq_share_key::setup_for_testing();
        let addr = address_of(worker);
        pq_share_key::set_protected_for_testing(vector[ec(2), ec(1), @0x0]);
        assert!(pq_share_key::protected_epoch_changes() == vector[ec(2), ec(1)], 0);
        register(worker, ec(1), test_xwing_ek_bytes(1));
        register(worker, ec(2), test_xwing_ek_bytes(2));
        // Failed attempts 3..6, then the running attempt 7 (protected once it starts).
        range_register(worker, 3, 5);
        pq_share_key::set_protected_for_testing(vector[ec(2), ec(1), ec(7)]);
        register(worker, ec(6), test_xwing_ek_bytes(6));
        register(worker, ec(7), test_xwing_ek_bytes(7));
        assert!(get_key_bcs(addr, ec(1)) == test_xwing_ek_bytes(1), 1);
        assert!(get_key_bcs(addr, ec(2)) == test_xwing_ek_bytes(2), 2);
        assert!(get_key_bcs(addr, ec(7)) == test_xwing_ek_bytes(7), 3);
        assert!(has_key_for(addr, ec(6)) && !has_key_for(addr, ec(5)) && !has_key_for(addr, ec(3)), 4);
        // Attempt 7 reached DONE: current 7, previous 2; 1 is no longer protected.
        pq_share_key::set_protected_for_testing(vector[ec(7), ec(2)]);
        register(worker, ec(8), test_xwing_ek_bytes(8));
        assert!(!has_key_for(addr, ec(1)) && has_key_for(addr, ec(2)) && has_key_for(addr, ec(7)), 7);
        assert!(has_key_for(addr, ec(6)) && has_key_for(addr, ec(8)), 8);
    }

    #[test(worker = @0x123)]
    /// Even if every retained key is protected, the new key is kept (the list grows by one).
    fun test_all_protected_keeps_new_key(worker: &signer) {
        pq_share_key::setup_for_testing();
        let addr = address_of(worker);
        pq_share_key::set_protected_for_testing(vector[ec(1), ec(2), ec(3), ec(4)]);
        range_register(worker, 1, 5);
        assert!(has_key_for(addr, ec(1)) && has_key_for(addr, ec(5)), 0);
    }

    #[test]
    /// The version seeds a handed-over key; it reads like a registered one.
    fun test_seed_by_version() {
        pq_share_key::setup_for_testing();
        let version = create_signer_for_test(@ace);
        let ek = pke::enc_key_from_bytes(test_xwing_ek_bytes(4));
        pq_share_key::seed(&version, @0x456, ec(4), ek);
        assert!(get_key_bcs(@0x456, ec(4)) == test_xwing_ek_bytes(4), 0);
    }

    #[test(other = @0x123)]
    #[expected_failure(abort_code = 0x50002, location = ace::live)]
    fun test_seed_only_by_version(other: &signer) {
        pq_share_key::setup_for_testing();
        pq_share_key::seed(other, @0x456, ec(4), pke::enc_key_from_bytes(test_xwing_ek_bytes(4)));
    }

    #[test(other = @0x123)]
    #[expected_failure(abort_code = 0x50002, location = ace::live)]
    fun test_protect_only_by_version(other: &signer) {
        pq_share_key::setup_for_testing();
        pq_share_key::set_protected_epoch_changes(other, vector[ec(1)]);
    }
}
