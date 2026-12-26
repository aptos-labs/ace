// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// AWAIT_KEYS: who must register, what `register` accepts, its deadline, and the pins every
/// sub-session takes from the registrations.
module ace::epoch_change_keys_tests {
    use std::option::{none, some};
    use std::signer::address_of;
    use std::string::utf8;
    use std::vector::range;
    use aptos_framework::timestamp;
    use ace::epoch_change::{
        awaiting_keys, failed, failure_reason, holders, must_register, new_attempt, register as register_one,
        registered, registrations_of, test_reg_data, touch,
    };
    use ace::epoch_change_test_utils::{
        addrs, completed_secret, create_subsessions, dkg_at, dkr_at, infos, register, request, setup,
    };
    use ace::pke;
    use ace::pq_dkg;
    use ace::pq_dkr;
    use ace::pq_vss;

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// A DKG-only transition needs registrations from the new committee only: a node only in
    /// cur_nodes is not a holder, and AWAIT_KEYS ends as soon as every node of nxt_nodes has
    /// registered. The registrations are what the epoch reads back.
    fun test_dkg_only_needs_no_old_committee_keys(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d, e];
        // cur = [a, b, c, d], nxt = [b, c, d, e]: e is only in nxt, a only in cur.
        let nxt = addrs(&ws, 1, 5);
        let ec = new_attempt(&caller, addrs(&ws, 0, 4), nxt, 60_000_000, @0x0, vector[], vector[request()]);
        assert!(holders(ec) == nxt, 0);
        assert!(!must_register(ec, address_of(&ws[0])) && must_register(ec, address_of(&ws[4])), 1);
        register(&ws, vector[1, 2, 3], ec);
        touch(ec);
        assert!(awaiting_keys(ec), 2); // e missing
        register(&ws, vector[4], ec);
        touch(ec);
        assert!(!awaiting_keys(ec) && nxt.all(|n| registered(ec, *n)), 3);
        let (endpoints, keys) = registrations_of(ec, &addrs(&ws, 0, 5));
        assert!(endpoints == vector[none(), some(utf8(b"http://n")), some(utf8(b"http://n")), some(utf8(b"http://n")), some(utf8(b"http://n"))], 4);
        assert!(keys[0].is_none() && keys[4] == some(pke::enc_key_from_bytes(pke::test_xwing_ek_bytes(4))), 5);
        create_subsessions(ec);
        let g = dkg_at(ec, 0);
        range(0, 5).for_each(|_| pq_dkg::touch(g));
        let vss = pq_dkg::vss_sessions_for_testing(g);
        assert!(vss.all(|v| pq_vss::holder_infos(*v) == infos(vector[1, 2, 3, 4])), 6);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// Resharing also needs the old committee's registrations: before the deadline AWAIT_KEYS
    /// waits for a node that is only in cur_nodes, and proceeds when it registers.
    fun test_reshare_waits_for_old_committee_keys(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d, e];
        let four = addrs(&ws, 0, 4);
        let secret = completed_secret(&framework, &ws, four, @0xec1);
        let nxt = addrs(&ws, 1, 5);
        let ec = new_attempt(&caller, four, nxt, 60_000_000, @0xec1, vector[secret], vector[]);
        assert!(must_register(ec, address_of(&ws[0])) && must_register(ec, address_of(&ws[4])), 0);
        nxt.push_back(address_of(&ws[0]));
        assert!(holders(ec) == nxt, 1);
        register(&ws, vector[1, 2, 3, 4], ec); // everyone but a (old committee only)
        touch(ec);
        timestamp::fast_forward_seconds(599);
        touch(ec);
        assert!(awaiting_keys(ec), 2);
        register(&ws, vector[0], ec);
        touch(ec);
        assert!(!awaiting_keys(ec) && nxt.all(|n| registered(ec, *n)), 3);
        create_subsessions(ec);
        let r = dkr_at(ec, 0);
        range(0, 5).for_each(|_| pq_dkr::touch(r));
        let dual = pq_dkr::vss_sessions_for_testing(r);
        let want = infos(vector[0, 1, 2, 3]);
        want.append(infos(vector[1, 2, 3, 4]));
        assert!(dual.all(|v| pq_vss::holder_infos(*v) == want), 4);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// After the deadline AWAIT_KEYS settles for n - f old and n' - f' new registrations (here
    /// n = n' = 4, f = 1). The missing node has no key in every VSS session of the DKR and
    /// the DKG (and cannot ACK).
    fun test_await_keys_deadline_settles_with_n_minus_f(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d];
        let four = addrs(&ws, 0, 4);
        let secret = completed_secret(&framework, &ws, four, @0xec1);
        let ec = new_attempt(&caller, four, four, 60_000_000, @0xec1, vector[secret], vector[request()]);
        register(&ws, vector[0, 1, 2], ec);
        touch(ec);
        assert!(awaiting_keys(ec), 0); // d has not registered
        timestamp::fast_forward_seconds(600);
        touch(ec); // deadline: 3 of 4 in both committees = n - f
        assert!(!awaiting_keys(ec) && !failed(ec) && !registered(ec, address_of(&ws[3])), 1);
        create_subsessions(ec);

        let (k0, k1, k2) = (some(pq_vss::test_holder_info(0)), some(pq_vss::test_holder_info(1)), some(pq_vss::test_holder_info(2)));
        let r = dkr_at(ec, 0);
        range(0, 5).for_each(|_| pq_dkr::touch(r));
        let dual = pq_dkr::vss_sessions_for_testing(r);
        let want_dual = vector[k0, k1, k2, none(), k0, k1, k2, none()];
        assert!(dual.length() == 4 && dual.all(|v| pq_vss::holder_infos(*v) == want_dual), 3);

        let g = dkg_at(ec, 0);
        range(0, 5).for_each(|_| pq_dkg::touch(g));
        let single = pq_dkg::vss_sessions_for_testing(g);
        assert!(single.all(|v| pq_vss::holder_infos(*v) == vector[k0, k1, k2, none()]), 4);

        // d is not registered: the ACK helper skips it, so the dealer must reveal d's opening.
        pq_vss::deal_and_ack_for_testing(&ws[0], single[0], &ws);
        assert!(!pq_vss::completed(single[0]), 5);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30002, location = ace::epoch_change)]
    /// Once AWAIT_KEYS is over, a late registration aborts: the registrations are final.
    fun test_register_after_await_keys_aborts(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d];
        let four = addrs(&ws, 0, 4);
        let ec = new_attempt(&caller, four, four, 60_000_000, @0x0, vector[], vector[request()]);
        register(&ws, vector[0, 1, 2], ec);
        timestamp::fast_forward_seconds(600);
        touch(ec);
        assert!(!awaiting_keys(ec) && !failed(ec), 0);
        register(&ws, vector[3], ec);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30012, location = ace::pq_vss)]
    /// A holder whose position has no key cannot ACK (it received no ciphertext).
    fun test_keyless_holder_cannot_ack(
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
    /// Below n' - f' new registrations at the AWAIT_KEYS deadline: FAILED (reason 1), no
    /// sub-session. Here n' = 5, f' = 1 and only 3 registered.
    fun test_await_keys_below_threshold_fails(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d, e];
        let ec = new_attempt(&caller, addrs(&ws, 0, 4), addrs(&ws, 0, 5), 60_000_000, @0x0, vector[], vector[request()]);
        register(&ws, vector[0, 1, 2], ec);
        timestamp::fast_forward_seconds(599);
        touch(ec);
        assert!(awaiting_keys(ec) && !failed(ec), 0);
        timestamp::fast_forward_seconds(1);
        touch(ec);
        assert!(failed(ec) && failure_reason(ec) == 1 && !awaiting_keys(ec), 1);
        range(0, 3).for_each(|_| touch(ec));
        let (dkrs, dkgs) = ace::epoch_change::subsessions_for_testing(ec);
        assert!(failed(ec) && dkrs.is_empty() && dkgs.is_empty(), 2);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    #[expected_failure(abort_code = 0x30002, location = ace::epoch_change)]
    /// FAILED is terminal: registering afterwards aborts.
    fun test_register_on_failed_attempt_aborts(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d, e];
        let ec = new_attempt(&caller, addrs(&ws, 0, 4), addrs(&ws, 0, 5), 60_000_000, @0x0, vector[], vector[request()]);
        timestamp::fast_forward_seconds(600);
        touch(ec);
        assert!(failed(ec), 0);
        register(&ws, vector[3], ec);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6)]
    /// Resharing needs n - f old-committee registrations at the deadline, even if the new
    /// committee is complete. cur = [a, b, c, d] (n = 4, f = 1). Attempt 2 (nxt = [b, c, d, e]):
    /// a is missing, old 3 of 4: proceeds. Attempt 3 (nxt = [c, d, e, f]): a and b missing, old
    /// 2 of 4: FAILED.
    fun test_await_keys_old_committee_threshold(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d, e, f];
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

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    #[expected_failure(abort_code = 0x50003, location = ace::epoch_change)]
    /// Only a holder of the attempt can register.
    fun test_register_rejects_non_holder(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d, e];
        let four = addrs(&ws, 0, 4);
        let ec = new_attempt(&caller, four, four, 60_000_000, @0x0, vector[], vector[request()]);
        register(&ws, vector[4], ec);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10005, location = ace::epoch_change)]
    /// One registration per holder per attempt.
    fun test_register_twice_aborts(framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer) {
        setup(&framework);
        let ws = vector[a, b, c, d];
        let four = addrs(&ws, 0, 4);
        let ec = new_attempt(&caller, four, four, 60_000_000, @0x0, vector[], vector[request()]);
        register(&ws, vector[0, 0], ec);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10006, location = ace::epoch_change)]
    /// `reg_data` must be exactly one BCS `RegData`.
    fun test_register_rejects_trailing_bytes(framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer) {
        setup(&framework);
        let ws = vector[a, b, c, d];
        let four = addrs(&ws, 0, 4);
        let ec = new_attempt(&caller, four, four, 60_000_000, @0x0, vector[], vector[request()]);
        let bytes = test_reg_data(1, b"http://n");
        bytes.push_back(0);
        register_one(&ws[0], ec, bytes);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10008, location = ace::epoch_change)]
    /// An empty endpoint is rejected.
    fun test_register_rejects_empty_endpoint(framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer) {
        setup(&framework);
        let ws = vector[a, b, c, d];
        let four = addrs(&ws, 0, 4);
        let ec = new_attempt(&caller, four, four, 60_000_000, @0x0, vector[], vector[request()]);
        register_one(&ws[0], ec, test_reg_data(1, b""));
    }
}
