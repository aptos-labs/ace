// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// AWAIT_KEYS: which nodes need keys, its deadline, and the key set every sub-session pins.
module ace::epoch_change_keys_tests {
    use std::option::{none, some};
    use std::signer::address_of;
    use std::vector::range;
    use aptos_framework::timestamp;
    use ace::epoch_change::{awaiting_keys, failed, failure_reason, key_set_of, new_attempt, pq_needs_key, touch};
    use ace::epoch_change_test_utils::{
        addrs, completed_secret, create_subsessions, dkg_at, dkr_at, pinned, register, request, setup,
    };
    use ace::pq_dkg;
    use ace::pq_dkr;
    use ace::pq_vss;

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// A DKG-only transition needs keys from the new committee only: a node only in cur_nodes
    /// does not need a key, and AWAIT_KEYS ends as soon as every node of nxt_nodes has one.
    fun test_dkg_only_needs_no_old_committee_keys(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d, e];
        // cur = [a, b, c, d], nxt = [b, c, d, e]: e is only in nxt, a only in cur.
        let nxt = addrs(&ws, 1, 5);
        let ec = new_attempt(&caller, addrs(&ws, 0, 4), nxt, 60_000_000, @0x0, vector[], vector[request()]);
        assert!(!pq_needs_key(ec, address_of(&ws[0])) && pq_needs_key(ec, address_of(&ws[4])), 0);
        register(&ws, vector[1, 2, 3], ec);
        touch(ec);
        assert!(awaiting_keys(ec), 1); // e missing
        register(&ws, vector[4], ec);
        touch(ec);
        let (set_nodes, has_key) = key_set_of(ec);
        assert!(!awaiting_keys(ec) && set_nodes == nxt && has_key == vector[true, true, true, true], 3);
        create_subsessions(ec);
        let g = dkg_at(ec, 0);
        range(0, 5).for_each(|_| pq_dkg::touch(g));
        let vss = pq_dkg::vss_sessions_for_testing(g);
        assert!(vss.all(|v| pq_vss::recipient_keys(*v) == pinned(ec, 4)), 4);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// Resharing also needs the old committee's keys: before the deadline AWAIT_KEYS waits for a
    /// node that is only in cur_nodes, and proceeds when it registers.
    fun test_reshare_waits_for_old_committee_keys(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d, e];
        register(&ws, vector[0, 1, 2, 3], @0xec1);
        let four = addrs(&ws, 0, 4);
        let secret = completed_secret(&framework, &ws, four, @0xec1);
        let nxt = addrs(&ws, 1, 5);
        let ec = new_attempt(&caller, four, nxt, 60_000_000, @0xec1, vector[secret], vector[]);
        assert!(pq_needs_key(ec, address_of(&ws[0])) && pq_needs_key(ec, address_of(&ws[4])), 0);
        register(&ws, vector[1, 2, 3, 4], ec); // everyone but a (old committee only)
        touch(ec);
        timestamp::fast_forward_seconds(599);
        touch(ec);
        assert!(awaiting_keys(ec), 2);
        register(&ws, vector[0], ec);
        touch(ec);
        let (set_nodes, has_key) = key_set_of(ec);
        nxt.push_back(address_of(&ws[0]));
        assert!(!awaiting_keys(ec) && set_nodes == nxt && has_key == vector[true, true, true, true, true], 4);
        create_subsessions(ec);
        let r = dkr_at(ec, 0);
        range(0, 5).for_each(|_| pq_dkr::touch(r));
        let dual = pq_dkr::vss_sessions_for_testing(r);
        assert!(dual.all(|v| pq_vss::recipient_keys(*v) == pinned(ec, 8)), 5);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// After the deadline AWAIT_KEYS settles for n - f old and n' - f' new keys (here
    /// n = n' = 4, f = 1). The key set is recorded then, for exactly this attempt's epoch change:
    /// the missing node has no key in every VSS session of the DKR and the DKG (and cannot ACK),
    /// even though it registers before the sub-sessions are created. A node that also registered
    /// a key for another epoch change is still pinned at this attempt's.
    fun test_await_keys_deadline_snapshot_ignores_late_keys(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d];
        register(&ws, vector[0, 1, 2, 3], @0xec1);
        let four = addrs(&ws, 0, 4);
        let secret = completed_secret(&framework, &ws, four, @0xec1);
        let ec = new_attempt(&caller, four, four, 60_000_000, @0xec1, vector[secret], vector[request()]);
        register(&ws, vector[0, 1, 2], ec);
        touch(ec);
        register(&ws, vector[2], @0xec3);
        touch(ec);
        assert!(awaiting_keys(ec), 0); // d has only its old key
        timestamp::fast_forward_seconds(600);
        touch(ec); // deadline: 3 of 4 in both committees = n - f
        let (_, has_key) = key_set_of(ec);
        assert!(!awaiting_keys(ec) && !failed(ec) && has_key == vector[true, true, true, false], 1);
        register(&ws, vector[3], ec); // too late: ignored
        create_subsessions(ec);

        let k = some(ec);
        let r = dkr_at(ec, 0);
        range(0, 5).for_each(|_| pq_dkr::touch(r));
        let dual = pq_dkr::vss_sessions_for_testing(r);
        let want_dual = vector[k, k, k, none(), k, k, k, none()];
        assert!(dual.length() == 4 && dual.all(|v| pq_vss::recipient_keys(*v) == want_dual), 3);

        let g = dkg_at(ec, 0);
        range(0, 5).for_each(|_| pq_dkg::touch(g));
        let single = pq_dkg::vss_sessions_for_testing(g);
        assert!(single.all(|v| pq_vss::recipient_keys(*v) == vector[k, k, k, none()]), 4);

        // d has no key: the ACK helper skips it, so the dealer must reveal d's opening.
        pq_vss::deal_and_ack_for_testing(&ws[0], single[0], &ws);
        assert!(!pq_vss::completed(single[0]), 5);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30012, location = ace::pq_vss)]
    /// A holder whose position has no key cannot ACK (it received no ciphertext).
    fun test_unpinned_holder_cannot_ack(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d];
        let four = addrs(&ws, 0, 4);
        let ec = new_attempt(&caller, four, four, 60_000_000, @0x0, vector[], vector[request()]);
        register(&ws, vector[0, 1, 2], ec);
        timestamp::fast_forward_seconds(600);
        create_subsessions(ec);
        let g = dkg_at(ec, 0);
        range(0, 5).for_each(|_| pq_dkg::touch(g));
        let v = pq_dkg::vss_sessions_for_testing(g)[0];
        pq_vss::deal_dummy_for_testing(&ws[0], v);
        pq_vss::on_share_holder_ack(&ws[3], v);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// Below n' - f' new keys at the AWAIT_KEYS deadline: FAILED (reason 1), no sub-session. Here
    /// n' = 5, f' = 1 and only 3 registered. A key for another epoch change does not count.
    /// FAILED is terminal: a key registered afterwards changes nothing.
    fun test_await_keys_below_threshold_fails(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d, e];
        let ec = new_attempt(&caller, addrs(&ws, 0, 4), addrs(&ws, 0, 5), 60_000_000, @0x0, vector[], vector[request()]);
        register(&ws, vector[0, 1, 2], ec);
        register(&ws, vector[3], @0xec3); // another epoch change
        timestamp::fast_forward_seconds(599);
        touch(ec);
        assert!(awaiting_keys(ec) && !failed(ec), 0);
        timestamp::fast_forward_seconds(1);
        touch(ec);
        assert!(failed(ec) && failure_reason(ec) == 1 && !awaiting_keys(ec), 1);
        register(&ws, vector[3, 4], ec);
        range(0, 3).for_each(|_| touch(ec));
        let (dkrs, dkgs) = ace::epoch_change::subsessions_for_testing(ec);
        assert!(failed(ec) && dkrs.is_empty() && dkgs.is_empty(), 3);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6)]
    /// Resharing needs n - f old-committee keys at the deadline, even if the new committee is
    /// complete. cur = [a, b, c, d] (n = 4, f = 1). Attempt 2 (nxt = [b, c, d, e]): a is missing,
    /// old 3 of 4: proceeds. Attempt 3 (nxt = [c, d, e, f]): a and b missing, old 2 of 4: FAILED.
    fun test_await_keys_old_committee_threshold(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d, e, f];
        register(&ws, vector[0, 1, 2, 3], @0xec1);
        let cur = addrs(&ws, 0, 4);
        let secret = completed_secret(&framework, &ws, cur, @0xec1);
        let ec = new_attempt(&caller, cur, addrs(&ws, 1, 5), 60_000_000, @0xec1, vector[secret], vector[]);
        register(&ws, vector[1, 2, 3, 4], ec);
        touch(ec);
        assert!(awaiting_keys(ec), 0); // before the deadline it waits for a
        let ec3 = new_attempt(&caller, cur, addrs(&ws, 2, 6), 60_000_000, @0xec1, vector[secret], vector[]);
        register(&ws, vector[2, 3, 4, 5], ec3);
        timestamp::fast_forward_seconds(600);
        touch(ec);
        assert!(!awaiting_keys(ec) && !failed(ec), 1);
        touch(ec3);
        assert!(failed(ec3) && failure_reason(ec3) == 1, 2);
    }
}
