// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// Dispatch to sub-sessions, results, FAILED and the overall deadline.
module ace::epoch_change_tests {
    use std::vector::range;
    use aptos_framework::account::create_signer_for_test;
    use aptos_framework::timestamp;
    use ace::epoch_change::{
        awaiting_keys, check_failed, completed, deadlines_micros, failed, failure_reason, is_session,
        key_set_of, new_attempt, pq_needs_key, requires_pq_keys, results, touch,
    };
    use ace::epoch_change_test_utils::{
        addrs, create_subsessions, dkg_at, dkr_at, fail_dealer, pinned, register, request, setup,
    };
    use ace::pq_dkg;
    use ace::pq_dkr;
    use ace::pq_vss;
    use ace::secret_usage;
    use ace_core::core;

    /// Epoch change 1 of `test_dispatches_dkg_then_dkr`: a new secret on `four`.
    fun create_secret(caller: &signer, ws: &vector<signer>, four: vector<address>): address {
        let ec1 = new_attempt(caller, four, four, 60_000_000, @0x0, vector[], vector[request()]);
        assert!(awaiting_keys(ec1) && requires_pq_keys(ec1) && is_session(ec1), 20);
        let (set_nodes, _) = key_set_of(ec1);
        assert!(set_nodes.is_empty(), 24); // no key set before AWAIT_KEYS ends
        register(ws, vector[0, 1, 2, 3], ec1);
        touch(ec1); // every key present: AWAIT_KEYS -> START_DKRS
        let (set_nodes, has_key) = key_set_of(ec1);
        assert!(!awaiting_keys(ec1) && set_nodes == four && has_key == vector[true, true, true, true], 25);
        create_subsessions(ec1);
        let dkg = dkg_at(ec1, 0);
        range(0, 5).for_each(|_| pq_dkg::touch(dkg));
        let vss = pq_dkg::vss_sessions_for_testing(dkg);
        assert!(pq_vss::threshold(vss[0]) == 2 && pq_vss::recipient_keys(vss[0]) == pinned(ec1, 4), 22);
        range(0, 4).for_each(|i| pq_vss::deal_and_ack_for_testing(&ws[i], vss[i], ws));
        pq_dkg::touch(dkg); // every session closed: DONE with Q = all four
        touch(ec1);
        assert!(completed(ec1) && !failed(ec1) && failure_reason(ec1) == 0, 3);
        let (_, secrets, _) = results(ec1);
        assert!(secrets == vector[pq_dkg::secret_of(dkg)], 4);
        ec1
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// A secret request goes to pq_dkg; resharing it goes to pq_dkr from the old committee's
    /// epoch change; the epoch change waits for both. Every attempt's keys are registered for
    /// its own session address and every sub-session pins the attempt's key set.
    fun test_dispatches_dkg_then_dkr(
        framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup(&framework);
        let ws = vector[a, b, c, d, e];
        let (all, four) = (addrs(&ws, 0, 5), addrs(&ws, 0, 4));
        let ec1 = create_secret(&caller, &ws, four);
        let (_, secrets, _) = results(ec1);

        let ec2 = new_attempt(&caller, four, all, 60_000_000, ec1, secrets, vector[]);
        register(&ws, vector[0, 1, 2, 3, 4], ec2);
        create_subsessions(ec2);
        let dkr = dkr_at(ec2, 0);
        range(0, 5).for_each(|_| pq_dkr::touch(dkr));
        let vss = pq_dkr::vss_sessions_for_testing(dkr);
        assert!(pq_vss::is_dual(vss[0]) && pq_vss::recipient_keys(vss[0]) == pinned(ec2, 9), 10);
        range(0, 4).for_each(|i| pq_vss::deal_and_ack_for_testing(&ws[i], vss[i], &ws));
        pq_dkr::touch(dkr);
        touch(ec2);
        assert!(!completed(ec2), 7);
        let digest = std::hash::sha3_256(b"x");
        range(1, 5).for_each(|i| pq_dkr::on_new_holder_digest(&ws[i], dkr, digest));
        touch(ec2);
        assert!(!completed(ec2), 13); // Four of five cannot end the window early.
        pq_dkr::on_new_holder_digest(&ws[0], dkr, digest);
        touch(ec2);
        assert!(completed(ec2), 8);
        let (nodes, secrets2, duration) = results(ec2);
        let s = &secrets2[0];
        assert!(nodes == all && duration == 60_000_000 && secrets2.length() == 1, 9);
        assert!(secret_usage::secret_keypair_id(s) == secret_usage::secret_keypair_id(&secrets[0]), 11);
        assert!(secret_usage::secret_session(s) == dkr, 12);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10001, location = ace::epoch_change)]
    /// `results` aborts on a FAILED attempt.
    fun test_results_aborts_on_failed(framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer) {
        setup(&framework);
        let four = addrs(&vector[a, b, c, d], 0, 4);
        let ec = new_attempt(&caller, four, four, 60_000_000, @0x0, vector[], vector[request()]);
        timestamp::fast_forward_seconds(600);
        touch(ec);
        assert!(failed(ec), 0);
        results(ec);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// A failed sub-session moves the attempt to FAILED (reason 2) and cancels every other
    /// unfinished sub-session (and their VSS sessions). Here the first of two DKGs fails: 2 of
    /// its 4 dealers are proven faulty, leaving fewer than n - f = 3 possible dealings.
    fun test_subsession_failure_fails_attempt(framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer) {
        setup(&framework);
        let ws = vector[a, b, c, d];
        let four = addrs(&ws, 0, 4);
        let ec = new_attempt(&caller, four, four, 60_000_000, @0x0, vector[], vector[request(), request()]);
        register(&ws, vector[0, 1, 2, 3], ec);
        create_subsessions(ec);
        let (g0, g1) = (dkg_at(ec, 0), dkg_at(ec, 1));
        range(0, 5).for_each(|_| { pq_dkg::touch(g0); pq_dkg::touch(g1) });
        let vss0 = pq_dkg::vss_sessions_for_testing(g0);
        let vss1 = pq_dkg::vss_sessions_for_testing(g1);
        range(0, 2).for_each(|i| fail_dealer(&ws[i], vss0[i], &ws));
        pq_dkg::touch(g0);
        assert!(pq_dkg::failed(g0) && !pq_dkg::failed(g1), 0);
        touch(ec);
        assert!(failed(ec) && failure_reason(ec) == 2, 1);
        assert!(pq_dkg::failed(g1) && vss1.all(|v| pq_vss::cancelled(*v)), 2);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// An attempt not DONE one hour after creation moves to FAILED (reason 3) at the next
    /// `touch` or `check_failed`, and its sub-sessions are cancelled.
    fun test_overall_deadline_fails_attempt(framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer) {
        setup(&framework);
        let ws = vector[a, b, c, d];
        let four = addrs(&ws, 0, 4);
        let start = timestamp::now_microseconds();
        let ec = new_attempt(&caller, four, four, 60_000_000, @0x0, vector[], vector[request()]);
        register(&ws, vector[0, 1, 2, 3], ec);
        let (key_deadline, total_deadline) = deadlines_micros(ec);
        assert!(key_deadline == start + 600_000_000 && total_deadline == start + 3_600_000_000, 0);
        create_subsessions(ec);
        let g = dkg_at(ec, 0);
        range(0, 5).for_each(|_| pq_dkg::touch(g));
        let vss = pq_dkg::vss_sessions_for_testing(g);
        // One dealing of n - f = 3, and nobody touches the DKG after its dealing phase, so it
        // never moves to FAIL by itself: the overall deadline catches it.
        pq_vss::deal_and_ack_for_testing(&ws[0], vss[0], &ws);
        pq_dkg::touch(g);
        timestamp::fast_forward_seconds(3599);
        touch(ec);
        assert!(!check_failed(ec) && !failed(ec), 1);
        timestamp::fast_forward_seconds(1);
        assert!(!failed(ec), 2); // the view reports the recorded state
        assert!(check_failed(ec) && failed(ec) && failure_reason(ec) == 3, 4);
        assert!(pq_dkg::failed(g) && vss.all(|v| pq_vss::cancelled(*v) || pq_vss::completed(*v)), 5);
        touch(ec);
        assert!(failed(ec) && !completed(ec), 6);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// A transition without secrets skips AWAIT_KEYS and needs no keys. It still has the
    /// overall deadline, which does not affect DONE.
    fun test_no_secret_transition_skips_await_keys(framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer) {
        setup(&framework);
        let ws = vector[a, b, c, d];
        let nodes = addrs(&ws, 0, 4);
        let ec = new_attempt(&caller, nodes, nodes, 60_000_000, @0x0, vector[], vector[]);
        assert!(!awaiting_keys(ec) && !requires_pq_keys(ec) && !pq_needs_key(ec, ws[0].address_of()), 0);
        assert!(is_session(ec) && !is_session(@0x0) && !is_session(ws[0].address_of()), 1);
        range(0, 3).for_each(|_| touch(ec)); // no DKRs, no DKGs, -> DONE
        assert!(completed(ec), 2);
        timestamp::fast_forward_seconds(7200);
        assert!(!check_failed(ec) && completed(ec), 3);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3)]
    #[expected_failure(abort_code = 0x10004, location = ace::epoch_change)]
    /// A committee needs 4..20 nodes.
    fun test_committee_too_small_rejected(framework: signer, caller: signer, a: signer, b: signer, c: signer) {
        setup(&framework);
        let three = addrs(&vector[a, b, c], 0, 3);
        new_attempt(&caller, three, three, 60_000_000, @0x0, vector[], vector[]);
    }

    #[test(framework = @0x1, caller = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30001, location = ace::live)]
    /// Once the core points at another version, `touch` aborts.
    fun test_touch_aborts_after_handover(framework: signer, caller: signer, a: signer, b: signer, c: signer, d: signer) {
        setup(&framework);
        let nodes = addrs(&vector[a, b, c, d], 0, 4);
        let ec = new_attempt(&caller, nodes, nodes, 60_000_000, @0x0, vector[], vector[]);
        core::update(&create_signer_for_test(@ace), @0xb, vector[]);
        touch(ec);
    }
}
