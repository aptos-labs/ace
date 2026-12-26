// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::pq_dkr_tests {
    use std::bcs;
    use std::hash::sha3_256;
    use std::option::{none, some};
    use std::string::utf8;
    use std::vector::range;
    use aptos_framework::account;
    use aptos_framework::timestamp;
    use aptos_std::from_bcs;
    use ace::pq_dkg;
    use ace::pq_dkr;
    use ace::pq_rq;
    use ace::pq_vss;
    use ace::secret_usage::{Self, Secret};

    /// Workers w_0..w_{num-1} at 0xa00 + i.
    fun setup(framework: &signer, num: u64): vector<signer> {
        timestamp::set_time_has_started_for_testing(framework);
        range(0, num).map(|i| account::create_signer_for_test(worker_addr(i)))
    }

    fun worker_addr(i: u64): address {
        from_bcs::to_address(bcs::to_bytes(&((i as u256) + 0xa00)))
    }

    fun addrs(ws: &vector<signer>, from: u64, to: u64): vector<address> {
        range(from, to).map(|i| ws[i].address_of())
    }

    /// A key and an endpoint for each of `n` nodes.
    fun keyed(n: u64): vector<std::option::Option<pq_vss::HolderInfo>> {
        pq_vss::test_holder_infos(n)
    }

    /// A completed pq_dkg among ws[0..n), every dealer qualified.
    fun completed_dkg(framework: &signer, ws: &vector<signer>, n: u64): address {
        let dkg = pq_dkg::new_session(framework, addrs(ws, 0, n), secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"), @0xec1, keyed(n));
        range(0, n + 1).for_each(|_| pq_dkg::touch(dkg));
        let vss = pq_dkg::vss_sessions_for_testing(dkg);
        range(0, n).for_each(|i| pq_vss::deal_and_ack_for_testing(&ws[i], vss[i], ws));
        pq_dkg::touch(dkg);
        assert!(pq_dkg::completed(dkg), 1000);
        dkg
    }

    /// pq_dkr resharing `secret` from `current` (shares stored under 0xec1) to `new_nodes`, every
    /// node of both committees registered with attempt 0xec1.
    fun new_dkr(framework: &signer, secret: Secret, current: vector<address>, new_nodes: vector<address>): address {
        let (old_infos, new_infos) = (keyed(current.length()), keyed(new_nodes.length()));
        pq_dkr::new_session(framework, secret, @0xec1, current, new_nodes, @0xec1, old_infos, new_infos)
    }

    /// pq_dkr from pq_dkg `dkg` (whose holders are ws[0..n_old)) to ws[new_from..new_to), with
    /// every dual session created (state VSS_IN_PROGRESS). Returns (dkr, vss_sessions).
    fun started_dkr(framework: &signer, dkg: address, ws: &vector<signer>, n_old: u64, new_from: u64, new_to: u64): (address, vector<address>) {
        let dkr = new_dkr(framework, pq_dkg::secret_of(dkg), addrs(ws, 0, n_old), addrs(ws, new_from, new_to));
        range(0, n_old + 1).for_each(|_| pq_dkr::touch(dkr));
        let vss = pq_dkr::vss_sessions_for_testing(dkr);
        assert!(vss.length() == n_old, 1001);
        (dkr, vss)
    }

    /// Old holder j (= ws[j]) completes its dual session: dummy deal, every position ACKed.
    fun complete_dealing(ws: &vector<signer>, vss: &vector<address>, j: u64) {
        pq_vss::deal_and_ack_for_testing(&ws[j], vss[j], ws);
        assert!(pq_vss::completed(vss[j]), 1002);
    }

    /// Every dual session completes and Q_rho freezes at once (no session open), with every
    /// dealer in it.
    fun freeze_all(dkr: address, ws: &vector<signer>, vss: &vector<address>) {
        range(0, vss.length()).for_each(|j| complete_dealing(ws, vss, j));
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr) == range(0, vss.length()), 1003);
    }

    /// The end of `dkr`'s dealing phase.
    fun deadline(dkr: address): u64 {
        pq_dkr::vss_start_micros_for_testing(dkr) + pq_vss::dealing_phase_micros()
    }

    /// Sets the chain clock to exactly `micros` (must be later than now).
    fun set_time(micros: u64) {
        timestamp::update_global_time_for_test(micros);
    }

    /// Dummy deal by old holder j, then old holder `fail_at` (global position) is not ACKed; after
    /// the ACK window the dealer reveals it with an opening that does not open its commitment, so
    /// the session FAILS (provably faulty dealer). `n_pos`: number of positions.
    fun fail_dealing(ws: &vector<signer>, vss: &vector<address>, j: u64, n_old: u64, n_pos: u64, fail_at: u64) {
        pq_vss::deal_dummy_for_testing(&ws[j], vss[j]);
        range(0, n_pos).for_each(|p| {
            if (p != fail_at) pq_vss::on_share_holder_ack_at(&ws[if (p < n_old) p else p - n_old], vss[j], p);
        });
        pq_vss::pass_ack_window_for_testing();
        pq_vss::upload_dummy_z_for_testing(&ws[j], vss[j]);
        let chunk = pq_vss::max_elements_per_tx();
        let start = 0;
        while (start < pq_vss::opening_elements()) {
            let salt = if (start == 0) sha3_256(b"salt") else vector[];
            pq_vss::reveal_for_testing(&ws[j], vss[j], fail_at, start, salt, range(0, chunk).map(|_| pq_rq::zero()));
            start += chunk;
        };
        assert!(pq_vss::failed(vss[j]), 1004);
    }

    fun post_digests(dkr: address, ws: &vector<signer>, holders: vector<u64>, digest: vector<u8>) {
        holders.for_each(|i| pq_dkr::on_new_holder_digest(&ws[i], dkr, digest));
    }

    // Digests are opaque to the chain (their preimage is pilvi SPEC.md §10.5), so tests use
    // arbitrary 32-byte values.
    fun digest_a(): vector<u8> { sha3_256(b"x = A") }

    fun digest_b(): vector<u8> { sha3_256(b"x = B") }


    #[test(framework = @0x1)]
    /// Old n = 4 (t = 2, f = 1, n - f = 3) -> new n' = 7 (t' = 3, f' = 2), committees overlapping
    /// in 4 nodes. Dealers 2, 0 and 3 complete in that order; dealer 1 never deals. While dealer 1
    /// is open Q_rho waits (the old rule froze at the first t = 2); at the deadline it freezes
    /// with every successful session, by dealer index: [0, 2, 3]. Dealer 1's session is
    /// cancelled. Five matching digests suffice at the opening deadline.
    fun test_dkr_4_to_7(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        vss.for_each_ref(|v| {
            assert!(pq_vss::is_dual(*v), 0);
            let (n, t, n_new, t_new) = pq_vss::dual_layout(*v);
            assert!(n == 4 && t == 2 && n_new == 7 && t_new == 3, 1);
        });

        complete_dealing(&ws, &vss, 2);
        timestamp::fast_forward_seconds(1);
        complete_dealing(&ws, &vss, 0);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr).is_empty(), 2);
        timestamp::fast_forward_seconds(1);
        complete_dealing(&ws, &vss, 3);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr).is_empty(), 3); // n - f succeeded, but dealer 1 is still open
        set_time(deadline(dkr) - 1);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr).is_empty(), 4);
        set_time(deadline(dkr));
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr) == vector[0, 2, 3], 5);
        assert!(pq_dkr::state_code_for_testing(dkr) == pq_dkr::state_await_digests(), 6);
        assert!(pq_vss::cancelled(vss[1]), 7);
        assert!(!pq_dkr::completed(dkr), 8);

        post_digests(dkr, &ws, vector[0, 1, 2, 3], digest_a());
        pq_dkr::touch(dkr); // no-op while waiting for digests
        assert!(!pq_dkr::completed(dkr), 9);
        post_digests(dkr, &ws, vector[6], digest_a());
        let end = pq_dkr::opening_deadline_for_testing(dkr);
        assert!(end == timestamp::now_microseconds() + 300_000_000, 14);
        set_time(end - 1);
        pq_dkr::touch(dkr);
        assert!(!pq_dkr::completed(dkr), 15);
        set_time(end);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::completed(dkr), 10);
        let (sessions, q_rho, digest) = pq_dkr::result(dkr);
        assert!(sessions == vss && q_rho == vector[0, 2, 3] && digest == digest_a(), 11);
        let secret = pq_dkr::secret_of(dkr);
        assert!(secret_usage::secret_keypair_id(&secret) == dkg && secret_usage::secret_session(&secret) == dkr, 12);
        assert!(secret_usage::secret_expected_usage(&secret) == 16 && secret_usage::secret_note(&secret) == utf8(b"pq"), 13);
    }

    #[test(framework = @0x1)]
    /// Old n = 7 (t = 3, f = 2, n - f = 5) -> new n' = 4 (t' = 2, f' = 1), new committee ws[5..9)
    /// (2 nodes overlap). Five dealers complete, dealers 4 and 5 stay open: Q_rho freezes at the
    /// deadline with the five, and 4 and 5 are cancelled. DONE on unanimity. A second
    /// DKR chained from this one is dealt by the 4 new holders.
    fun test_dkr_7_to_4_and_chain(framework: signer) {
        let ws = setup(&framework, 9);
        let dkg = completed_dkg(&framework, &ws, 7);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 7, 5, 9);
        let (n, t, n_new, t_new) = pq_vss::dual_layout(vss[0]);
        assert!(n == 7 && t == 3 && n_new == 4 && t_new == 2, 0);

        complete_dealing(&ws, &vss, 6);
        complete_dealing(&ws, &vss, 1);
        complete_dealing(&ws, &vss, 0);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr).is_empty(), 1); // t = 3 completed: no longer enough
        complete_dealing(&ws, &vss, 2);
        complete_dealing(&ws, &vss, 3);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr).is_empty(), 2);
        set_time(deadline(dkr));
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr) == vector[0, 1, 2, 3, 6], 3);
        assert!(pq_vss::cancelled(vss[4]) && pq_vss::cancelled(vss[5]), 4);

        post_digests(dkr, &ws, vector[5, 8], digest_a());
        assert!(!pq_dkr::completed(dkr), 5);
        post_digests(dkr, &ws, vector[7, 6], digest_a());
        assert!(pq_dkr::completed(dkr), 6);

        // Chain: reshare from the 4 holders of `dkr` back to ws[0..4).
        let dkr2 = new_dkr(&framework, pq_dkr::secret_of(dkr), addrs(&ws, 5, 9), addrs(&ws, 0, 4));
        range(0, 5).for_each(|_| pq_dkr::touch(dkr2));
        let vss2 = pq_dkr::vss_sessions_for_testing(dkr2);
        assert!(vss2.length() == 4, 8);
        assert!(pq_vss::dealer_of(vss2[0]) == worker_addr(5), 9);
        let (n2, t2, _, _) = pq_vss::dual_layout(vss2[0]);
        assert!(n2 == 4 && t2 == 2, 10);
    }

    #[test(framework = @0x1)]
    /// The dealer that completes first no longer fixes Q_rho (the race the old rule had): dealer
    /// 3 completes first and dealer 0 second, which used to freeze Q_rho = [3, 0] and cancel the
    /// rest. Now Q_rho waits while dealers 1 and 2 are open, then freezes with all four as soon as
    /// they complete, well before the deadline. So a malicious dealer that finishes early cannot
    /// choose Q_rho's composition, and every honest dealer is in it.
    fun test_dkr_first_completed_dealers_do_not_fix_q_rho(framework: signer) {
        let ws = setup(&framework, 4);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 4);
        complete_dealing(&ws, &vss, 3);
        pq_dkr::touch(dkr);
        timestamp::fast_forward_seconds(20);
        complete_dealing(&ws, &vss, 0);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr).is_empty(), 0);
        timestamp::fast_forward_seconds(20);
        complete_dealing(&ws, &vss, 2);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr).is_empty(), 1); // dealer 1 still open
        complete_dealing(&ws, &vss, 1);
        pq_dkr::touch(dkr);
        assert!(timestamp::now_microseconds() < deadline(dkr), 2);
        assert!(pq_dkr::q_rho(dkr) == vector[0, 1, 2, 3], 3);
        assert!(vss.all(|v| pq_vss::completed(*v)), 4);
    }


    #[test(framework = @0x1)]
    /// Dealer 0 is the first to reach the reveal phase, but its reveal for a non-ACKing new
    /// holder does not open its commitment: its dual session FAILS and never enters Q_rho. Once
    /// the other three complete no session is open: Q_rho = [1, 2, 3] at once.
    fun test_cheating_dealer_excluded_via_reveal(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        // Everyone ACKs except new holder 6 (global position 4 + 6 = 10).
        fail_dealing(&ws, &vss, 0, 4, 11, 10);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr).is_empty() && !pq_dkr::failed(dkr), 1);

        complete_dealing(&ws, &vss, 3);
        complete_dealing(&ws, &vss, 1);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr).is_empty(), 2); // dealer 2 still open
        complete_dealing(&ws, &vss, 2);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr) == vector[1, 2, 3], 3);
        assert!(pq_vss::failed(vss[0]) && !pq_vss::cancelled(vss[0]), 4);
    }


    #[test(framework = @0x1)]
    /// At n' = 5 the old 2f' + 1 rule would accept three. Now four are needed.
    fun test_five_holder_deadline(framework: signer) {
        let ws = setup(&framework, 5);
        let dkg = completed_dkg(&framework, &ws, 4);
        range(0, 3).for_each(|i| {
            let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 5);
            freeze_all(dkr, &ws, &vss);
            if (i > 0) post_digests(dkr, &ws, vector[1, 2, 3], digest_a());
            if (i == 2) post_digests(dkr, &ws, vector[4], digest_a());
            pq_dkr::touch(dkr);
            assert!(!pq_dkr::completed(dkr) && !pq_dkr::failed(dkr), 0);
            set_time(pq_dkr::opening_deadline_for_testing(dkr));
            pq_dkr::touch(dkr);
            assert!(pq_dkr::completed(dkr) == (i == 2), 1);
            assert!(pq_dkr::failed(dkr) == (i != 2), 2);
        });
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30009, location = ace::pq_dkr)]
    fun test_late_digest_before_touch(framework: signer) {
        let ws = setup(&framework, 5);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 5);
        freeze_all(dkr, &ws, &vss);
        post_digests(dkr, &ws, vector[0, 1, 2], digest_a());
        set_time(pq_dkr::opening_deadline_for_testing(dkr));
        post_digests(dkr, &ws, vector[3], digest_a());
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_vss)]
    /// Dealer 3 had not committed when Q_rho froze at the deadline: its session is cancelled and
    /// its commit is rejected.
    fun test_late_dealer_cancelled_at_freeze(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        range(0, 3).for_each(|j| complete_dealing(&ws, &vss, j));
        set_time(deadline(dkr));
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr) == vector[0, 1, 2], 0);
        assert!(pq_vss::cancelled(vss[3]), 1);
        let digests = range(0, 11).map(|p| sha3_256(bcs::to_bytes(&p)));
        pq_vss::commit_for_testing(&ws[3], vss[3], digests, digests, sha3_256(b"z"));
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_vss)]
    /// Dealer 2 had committed and was waiting for ACKs when Q_rho froze at the deadline: after
    /// cancellation it cannot start the reveal path (no z upload).
    fun test_cancelled_session_rejects_z_upload(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        pq_vss::deal_dummy_for_testing(&ws[2], vss[2]);
        range(0, 10).for_each(|p| pq_vss::on_share_holder_ack_at(&ws[if (p < 4) p else p - 4], vss[2], p));
        complete_dealing(&ws, &vss, 0);
        complete_dealing(&ws, &vss, 1);
        complete_dealing(&ws, &vss, 3);
        set_time(deadline(dkr));
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr) == vector[0, 1, 3] && pq_vss::cancelled(vss[2]), 0);
        pq_vss::upload_dummy_z_for_testing(&ws[2], vss[2]);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_vss)]
    /// A recipient of a cancelled session cannot ACK it either.
    fun test_cancelled_session_rejects_acks(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        pq_vss::deal_dummy_for_testing(&ws[2], vss[2]);
        complete_dealing(&ws, &vss, 0);
        complete_dealing(&ws, &vss, 1);
        complete_dealing(&ws, &vss, 3);
        set_time(deadline(dkr));
        pq_dkr::touch(dkr);
        pq_vss::on_share_holder_ack_at(&ws[0], vss[2], 0);
    }

    #[test(framework = @0x1)]
    /// Old n = 4: once 2 dual sessions FAILED, n - f = 3 successes are impossible -> FAIL at
    /// once, without waiting for the deadline; the open sessions are cancelled.
    fun test_dkr_fails_when_n_minus_f_dealings_cannot_succeed(framework: signer) {
        let ws = setup(&framework, 4);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 4);
        // Every position ACKed except new holder 3 (global position 7), whose reveal is bad.
        fail_dealing(&ws, &vss, 0, 4, 8, 7);
        complete_dealing(&ws, &vss, 3);
        pq_dkr::touch(dkr);
        assert!(!pq_dkr::failed(dkr), 0);
        fail_dealing(&ws, &vss, 1, 4, 8, 7);
        pq_dkr::touch(dkr);
        assert!(timestamp::now_microseconds() < deadline(dkr), 1);
        assert!(pq_dkr::failed(dkr) && pq_dkr::q_rho(dkr).is_empty(), 2);
        assert!(pq_vss::cancelled(vss[2]) && pq_vss::completed(vss[3]), 3);
    }

    #[test(framework = @0x1)]
    /// Two dealers complete (t = 2, enough for the old rule) and two never deal: the session
    /// waits until the deadline, then FAILs with 2 < n - f = 3 successes (the network model was
    /// violated; the epoch change retries). The open sessions are cancelled.
    fun test_dkr_fails_at_deadline_below_n_minus_f(framework: signer) {
        let ws = setup(&framework, 4);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 4);
        complete_dealing(&ws, &vss, 0);
        complete_dealing(&ws, &vss, 1);
        pq_dkr::touch(dkr);
        assert!(!pq_dkr::failed(dkr) && pq_dkr::q_rho(dkr).is_empty(), 0);
        set_time(deadline(dkr) - 1);
        pq_dkr::touch(dkr);
        assert!(!pq_dkr::failed(dkr), 1);
        set_time(deadline(dkr));
        pq_dkr::touch(dkr);
        assert!(pq_dkr::failed(dkr) && pq_dkr::q_rho(dkr).is_empty(), 2);
        assert!(pq_vss::cancelled(vss[2]) && pq_vss::cancelled(vss[3]), 3);
    }


    #[test(framework = @0x1)]
    /// Five A and two B wait for the deadline even when every holder has posted.
    fun test_mismatched_digests_below_quorum_do_not_finalize(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        freeze_all(dkr, &ws, &vss);
        post_digests(dkr, &ws, vector[0, 2, 4, 6], digest_a());
        post_digests(dkr, &ws, vector[1, 3], digest_b());
        assert!(!pq_dkr::completed(dkr) && !pq_dkr::failed(dkr), 0);
        post_digests(dkr, &ws, vector[5], digest_a());
        assert!(!pq_dkr::completed(dkr), 3);
        set_time(pq_dkr::opening_deadline_for_testing(dkr));
        pq_dkr::touch(dkr);
        assert!(pq_dkr::completed(dkr), 1);
        let (_, _, digest) = pq_dkr::result(dkr);
        assert!(digest == digest_a(), 2);
    }

    #[test(framework = @0x1)]
    /// n' = 7, quorum 5: three A and three B leave one holder, so neither can reach 5 -> FAIL.
    fun test_split_digests_fail(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        freeze_all(dkr, &ws, &vss);
        post_digests(dkr, &ws, vector[0, 1, 2], digest_a());
        post_digests(dkr, &ws, vector[3, 4], digest_b());
        assert!(!pq_dkr::failed(dkr), 0); // A: 3 + 2 remaining = 5
        post_digests(dkr, &ws, vector[5], digest_b());
        assert!(!pq_dkr::failed(dkr), 2);
        set_time(pq_dkr::opening_deadline_for_testing(dkr));
        pq_dkr::touch(dkr);
        assert!(pq_dkr::failed(dkr) && !pq_dkr::completed(dkr), 1);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_dkr)]
    fun test_no_double_digest(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        freeze_all(dkr, &ws, &vss);
        post_digests(dkr, &ws, vector[0], digest_a());
        post_digests(dkr, &ws, vector[0], digest_a());
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x50004, location = ace::pq_dkr)]
    /// Old-only holders (ws[0..5) when resharing 7 -> ws[5..9)) cannot post digests.
    fun test_digest_from_non_new_holder(framework: signer) {
        let ws = setup(&framework, 9);
        let dkg = completed_dkg(&framework, &ws, 7);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 7, 5, 9);
        freeze_all(dkr, &ws, &vss);
        post_digests(dkr, &ws, vector[0], digest_a());
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30003, location = ace::pq_dkr)]
    /// Before Q_rho is frozen there is no x to digest (here dealers 1..3 are still open).
    fun test_digest_before_freeze(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        complete_dealing(&ws, &vss, 0);
        pq_dkr::touch(dkr);
        post_digests(dkr, &ws, vector[0], digest_a());
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10006, location = ace::pq_dkr)]
    fun test_digest_must_be_32_bytes(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        freeze_all(dkr, &ws, &vss);
        post_digests(dkr, &ws, vector[0], b"short");
    }


    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30002, location = ace::pq_dkr)]
    /// `secret_of` needs a completed session.
    fun test_secret_of_requires_done(framework: signer) {
        let ws = setup(&framework, 4);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, _) = started_dkr(&framework, dkg, &ws, 4, 0, 4);
        pq_dkr::secret_of(dkr);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_vss)]
    /// Resharing to 21 nodes is rejected (committee limit 20).
    fun test_dkr_rejects_committee_above_20(framework: signer) {
        let ws = setup(&framework, 4);
        let dkg = completed_dkg(&framework, &ws, 4);
        let nodes = range(0, 21).map(|i| from_bcs::to_address(bcs::to_bytes(&((i as u256) + 0x1000))));
        new_dkr(&framework, pq_dkg::secret_of(dkg), addrs(&ws, 0, 4), nodes);
    }

    #[test(framework = @0x1)]
    /// The dual sessions carry both segments' infos exactly as given: old segment first, then new.
    fun test_dkr_infos_as_given(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        // Attempt 2: everyone but ws[1] (old and new committee) and ws[6] (new only) registered.
        let (k0, k2, k3, k4, k5) = (some(pq_vss::test_holder_info(0)), some(pq_vss::test_holder_info(2)), some(pq_vss::test_holder_info(3)), some(pq_vss::test_holder_info(4)), some(pq_vss::test_holder_info(5)));
        let old_keys = vector[k0, none(), k2, k3];
        let new_keys = vector[k0, none(), k2, k3, k4, k5, none()];
        let dkr = pq_dkr::new_session(
            &framework, pq_dkg::secret_of(dkg), @0xec1, addrs(&ws, 0, 4), addrs(&ws, 0, 7), @0xec2, old_keys, new_keys,
        );
        range(0, 5).for_each(|_| pq_dkr::touch(dkr));
        let want = old_keys;
        want.append(new_keys);
        pq_dkr::vss_sessions_for_testing(dkr).for_each(|v| assert!(pq_vss::holder_infos(v) == want, 0));
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x1000a, location = ace::pq_dkr)]
    /// One info per node in each segment.
    fun test_dkr_infos_length_checked(framework: signer) {
        let ws = setup(&framework, 4);
        let dkg = completed_dkg(&framework, &ws, 4);
        pq_dkr::new_session(
            &framework, pq_dkg::secret_of(dkg), @0xec1, addrs(&ws, 0, 4), addrs(&ws, 0, 4), @0xec2, keyed(4), keyed(3),
        );
    }

    #[test(framework = @0x1)]
    /// The creator's cancel fails the DKR and cancels its open dual sessions.
    fun test_dkr_cancel(framework: signer) {
        let ws = setup(&framework, 4);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 4);
        complete_dealing(&ws, &vss, 0);
        pq_dkr::cancel(&framework, dkr);
        assert!(pq_dkr::failed(dkr), 0);
        assert!(pq_vss::completed(vss[0]) && pq_vss::cancelled(vss[1]), 1);
    }

    #[test(framework = @0x1, other = @0xbad)]
    #[expected_failure(abort_code = 0x50008, location = ace::pq_dkr)]
    fun test_dkr_cancel_creator_only(framework: signer, other: signer) {
        let ws = setup(&framework, 4);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, _) = started_dkr(&framework, dkg, &ws, 4, 0, 4);
        pq_dkr::cancel(&other, dkr);
    }
}
