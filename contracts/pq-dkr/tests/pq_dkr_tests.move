// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::pq_dkr_tests {
    use std::bcs;
    use std::hash::sha3_256;
    use std::signer::address_of;
    use std::string::utf8;
    use std::vector::range;
    use aptos_framework::account;
    use aptos_framework::timestamp;
    use aptos_std::from_bcs;
    use ace::pq_dkg;
    use ace::pq_dkr;
    use ace::pq_rq;
    use ace::pq_share_key;
    use ace::pq_vss;
    use ace::secret_usage;

    /// Workers w_0..w_{num-1} at 0xa00 + i, each with a registered PQ share key.
    fun setup(framework: &signer, num: u64): vector<signer> {
        timestamp::set_time_has_started_for_testing(framework);
        let ws = range(0, num).map(|i| account::create_signer_for_test(worker_addr(i)));
        ws.for_each_ref(|w| pq_share_key::register(w, 1, pq_share_key::test_xwing_ek_bytes(1)));
        ws
    }

    fun worker_addr(i: u64): address {
        from_bcs::to_address(bcs::to_bytes(&((i as u256) + 0xa00)))
    }

    fun addrs(ws: &vector<signer>, from: u64, to: u64): vector<address> {
        range(from, to).map(|i| address_of(&ws[i]))
    }

    /// Key set of label 1 over every worker.
    fun all_keys(ws: &vector<signer>): pq_vss::KeySet {
        pq_vss::key_set_snapshot(1, addrs(ws, 0, ws.length()))
    }

    /// A completed pq_dkg among ws[0..n), every dealer qualified.
    fun completed_dkg(framework: &signer, ws: &vector<signer>, n: u64): address {
        let dkg = pq_dkg::new_session(framework, addrs(ws, 0, n), secret_usage::usage_pilvi_dprf_12544_q318(), utf8(b"pq"), all_keys(ws));
        range(0, n + 1).for_each(|_| pq_dkg::touch(dkg));
        let vss = pq_dkg::vss_sessions_for_testing(dkg);
        range(0, n).for_each(|i| pq_vss::deal_and_ack_for_testing(&ws[i], vss[i], ws));
        pq_dkg::touch(dkg);
        assert!(pq_dkg::completed(dkg), 1000);
        dkg
    }

    /// pq_dkr from `previous` (whose holders are ws[0..n_old)) to ws[new_from..new_to), with every
    /// dual session created (state VSS_IN_PROGRESS). Returns (dkr, vss_sessions).
    fun started_dkr(framework: &signer, previous: address, ws: &vector<signer>, n_old: u64, new_from: u64, new_to: u64): (address, vector<address>) {
        let dkr = pq_dkr::new_session(framework, previous, addrs(ws, new_from, new_to), all_keys(ws));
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

    fun post_digests(dkr: address, ws: &vector<signer>, holders: vector<u64>, digest: vector<u8>) {
        holders.for_each(|i| pq_dkr::on_new_holder_digest(&ws[i], dkr, digest));
    }

    // Digests are opaque to the chain (their preimage is pilvi SPEC.md §10.5), so tests use
    // arbitrary 32-byte values.
    fun digest_a(): vector<u8> { sha3_256(b"x = A") }

    fun digest_b(): vector<u8> { sha3_256(b"x = B") }

    // ── Happy paths ──────────────────────────────────────────────────────────

    #[test(framework = @0x1)]
    /// Old n = 4 (t = 2, f = 1) -> new n' = 7 (t' = 3, f' = 2), committees overlapping in 4 nodes.
    /// Dealers 2, 0 and 3 complete in that order before anyone touches: Q_rho = [2, 0] (the
    /// first t by completion time, not by index). Dealer 3 stays completed but outside Q_rho;
    /// dealer 1's open session is cancelled. DONE at t' + f' = 5 matching digests.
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
        timestamp::fast_forward_seconds(1);
        complete_dealing(&ws, &vss, 3);
        assert!(pq_dkr::q_rho(dkr).is_empty(), 2);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr) == vector[2, 0], 3);
        assert!(pq_dkr::state_code_for_testing(dkr) == pq_dkr::state_await_digests(), 4);
        assert!(pq_vss::cancelled(vss[1]), 5);
        assert!(pq_vss::completed(vss[3]) && !pq_vss::cancelled(vss[3]), 6);
        assert!(!pq_dkr::completed(dkr), 7);

        post_digests(dkr, &ws, vector[0, 1, 2, 3], digest_a());
        pq_dkr::touch(dkr); // no-op while waiting for digests
        assert!(!pq_dkr::completed(dkr), 8);
        post_digests(dkr, &ws, vector[6], digest_a());
        assert!(pq_dkr::completed(dkr), 9);
        let (sessions, q_rho, digest) = pq_dkr::result(dkr);
        assert!(sessions == vss && q_rho == vector[2, 0] && digest == digest_a(), 10);
        let (original, nodes, t) = pq_dkr::params_for_resharing(dkr);
        assert!(original == dkg && nodes == addrs(&ws, 0, 7) && t == 3, 11);
        let (kid, scheme, _, _) = pq_dkr::keypair_id_scheme_usage_and_note(dkr);
        assert!(kid == dkg && scheme == secret_usage::group_scheme_none(), 12);
    }

    #[test(framework = @0x1)]
    /// Old n = 7 (t = 3) -> new n' = 4 (t' = 2, f' = 1), new committee ws[5..9) (2 nodes overlap).
    /// Dealers 0, 1, 6 complete in the same block: ties are broken by index. DONE at 3 matching
    /// digests. A second DKR chained from this one is dealt by the 4 new holders.
    fun test_dkr_7_to_4_and_chain(framework: signer) {
        let ws = setup(&framework, 9);
        let dkg = completed_dkg(&framework, &ws, 7);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 7, 5, 9);
        let (n, t, n_new, t_new) = pq_vss::dual_layout(vss[0]);
        assert!(n == 7 && t == 3 && n_new == 4 && t_new == 2, 0);

        complete_dealing(&ws, &vss, 6);
        complete_dealing(&ws, &vss, 1);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr).is_empty(), 1); // 2 < t = 3
        complete_dealing(&ws, &vss, 0);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr) == vector[0, 1, 6], 2);
        range(2, 6).for_each(|j| assert!(pq_vss::cancelled(vss[j]), 100 + j));

        post_digests(dkr, &ws, vector[5, 8], digest_a());
        assert!(!pq_dkr::completed(dkr), 3);
        post_digests(dkr, &ws, vector[7], digest_a());
        assert!(pq_dkr::completed(dkr), 4);
        let (_, nodes, t2) = pq_dkr::params_for_resharing(dkr);
        assert!(nodes == addrs(&ws, 5, 9) && t2 == 2, 5);

        // Chain: reshare from the 4 holders of `dkr` back to ws[0..4).
        let dkr2 = pq_dkr::new_session(&framework, dkr, addrs(&ws, 0, 4), all_keys(&ws));
        range(0, 5).for_each(|_| pq_dkr::touch(dkr2));
        let vss2 = pq_dkr::vss_sessions_for_testing(dkr2);
        assert!(vss2.length() == 4, 6);
        assert!(pq_vss::dealer_of(vss2[0]) == worker_addr(5), 7);
        let (kid2, _, _, _) = pq_dkr::keypair_id_scheme_usage_and_note(dkr2);
        assert!(kid2 == dkg, 8);
    }

    // ── Cheating dealer ──────────────────────────────────────────────────────

    #[test(framework = @0x1)]
    /// Dealer 0 is the first to reach the reveal phase, but its reveal for a non-ACKing new
    /// holder does not open its commitment: its dual session FAILS and never enters Q_rho.
    fun test_cheating_dealer_excluded_via_reveal(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);

        pq_vss::deal_dummy_for_testing(&ws[0], vss[0]);
        // Everyone ACKs except new holder 6 (global position 4 + 6 = 10).
        range(0, 10).for_each(|p| {
            let w = if (p < 4) p else p - 4;
            pq_vss::on_share_holder_ack_at(&ws[w], vss[0], p);
        });
        timestamp::fast_forward_seconds(11);
        pq_vss::upload_dummy_z_for_testing(&ws[0], vss[0]); // matches z_hash; only the opening is bad
        let chunk = pq_vss::max_elements_per_tx();
        let start = 0;
        while (start < pq_vss::opening_elements()) {
            let salt = if (start == 0) sha3_256(b"salt") else vector[];
            pq_vss::reveal_for_testing(&ws[0], vss[0], 10, start, salt, range(0, chunk).map(|_| pq_rq::zero()));
            start += chunk;
        };
        assert!(pq_vss::failed(vss[0]), 0);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr).is_empty(), 1);

        complete_dealing(&ws, &vss, 3);
        complete_dealing(&ws, &vss, 1);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr) == vector[1, 3], 2);
        assert!(pq_vss::failed(vss[0]) && !pq_vss::cancelled(vss[0]), 3);
        assert!(pq_vss::cancelled(vss[2]), 4);
    }

    // ── Q_rho freeze and cancellation ────────────────────────────────────────

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_vss)]
    /// Dealer 3 had not committed when Q_rho froze: its session is cancelled and its commit is
    /// rejected.
    fun test_late_dealer_cancelled_at_freeze(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        complete_dealing(&ws, &vss, 0);
        complete_dealing(&ws, &vss, 1);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::q_rho(dkr) == vector[0, 1], 0);
        assert!(pq_vss::cancelled(vss[3]) && pq_vss::cancelled(vss[2]), 1);
        let digests = range(0, 11).map(|p| sha3_256(bcs::to_bytes(&p)));
        pq_vss::commit_for_testing(&ws[3], vss[3], digests, digests, sha3_256(b"z"));
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_vss)]
    /// Dealer 2 had committed and was waiting for ACKs when Q_rho froze: after cancellation it
    /// cannot start the reveal path (no z upload).
    fun test_cancelled_session_rejects_z_upload(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        pq_vss::deal_dummy_for_testing(&ws[2], vss[2]);
        range(0, 10).for_each(|p| pq_vss::on_share_holder_ack_at(&ws[if (p < 4) p else p - 4], vss[2], p));
        complete_dealing(&ws, &vss, 0);
        complete_dealing(&ws, &vss, 1);
        pq_dkr::touch(dkr);
        assert!(pq_vss::cancelled(vss[2]), 0);
        timestamp::fast_forward_seconds(11);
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
        pq_dkr::touch(dkr);
        pq_vss::on_share_holder_ack_at(&ws[0], vss[2], 0);
    }

    #[test(framework = @0x1)]
    /// Old n = 4, t = 2: once 3 dual sessions FAILED, t completions are impossible -> FAIL.
    fun test_dkr_fails_when_too_few_dealings_can_complete(framework: signer) {
        let ws = setup(&framework, 4);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 4);
        range(0, 3).for_each(|j| {
            pq_vss::deal_dummy_for_testing(&ws[j], vss[j]);
            // Every position ACKed except new holder 3 (global position 7).
            range(0, 7).for_each(|p| pq_vss::on_share_holder_ack_at(&ws[p % 4], vss[j], p));
        });
        timestamp::fast_forward_seconds(11);
        range(0, 3).for_each(|j| {
            pq_vss::upload_dummy_z_for_testing(&ws[j], vss[j]);
            let start = 0;
            while (start < pq_vss::opening_elements()) {
                let salt = if (start == 0) sha3_256(b"salt") else vector[];
                pq_vss::reveal_for_testing(&ws[j], vss[j], 7, start, salt, range(0, 5).map(|_| pq_rq::zero()));
                start += 5;
            };
            assert!(pq_vss::failed(vss[j]), j);
            pq_dkr::touch(dkr);
            assert!(pq_dkr::failed(dkr) == (j == 2), 10 + j);
        });
    }

    // ── New-holder digests ───────────────────────────────────────────────────

    #[test(framework = @0x1)]
    /// n' = 7: quorum t' + f' = 5. Four A and two B do not finalize (A can still reach 5);
    /// the last holder's A does.
    fun test_mismatched_digests_below_quorum_do_not_finalize(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        complete_dealing(&ws, &vss, 0);
        complete_dealing(&ws, &vss, 1);
        pq_dkr::touch(dkr);
        post_digests(dkr, &ws, vector[0, 2, 4, 6], digest_a());
        post_digests(dkr, &ws, vector[1, 3], digest_b());
        assert!(!pq_dkr::completed(dkr) && !pq_dkr::failed(dkr), 0);
        post_digests(dkr, &ws, vector[5], digest_a());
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
        complete_dealing(&ws, &vss, 0);
        complete_dealing(&ws, &vss, 1);
        pq_dkr::touch(dkr);
        post_digests(dkr, &ws, vector[0, 1, 2], digest_a());
        post_digests(dkr, &ws, vector[3, 4], digest_b());
        assert!(!pq_dkr::failed(dkr), 0); // A: 3 + 2 remaining = 5
        post_digests(dkr, &ws, vector[5], digest_b());
        assert!(pq_dkr::failed(dkr) && !pq_dkr::completed(dkr), 1);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_dkr)]
    fun test_no_double_digest(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        let (dkr, vss) = started_dkr(&framework, dkg, &ws, 4, 0, 7);
        complete_dealing(&ws, &vss, 0);
        complete_dealing(&ws, &vss, 1);
        pq_dkr::touch(dkr);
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
        range(0, 3).for_each(|j| complete_dealing(&ws, &vss, j));
        pq_dkr::touch(dkr);
        post_digests(dkr, &ws, vector[0], digest_a());
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30003, location = ace::pq_dkr)]
    /// Before Q_rho is frozen there is no x to digest.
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
        complete_dealing(&ws, &vss, 0);
        complete_dealing(&ws, &vss, 1);
        pq_dkr::touch(dkr);
        post_digests(dkr, &ws, vector[0], b"short");
    }

    // ── Creation ─────────────────────────────────────────────────────────────

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_dkr)]
    fun test_dkr_requires_completed_source(framework: signer) {
        let ws = setup(&framework, 4);
        let nodes = addrs(&ws, 0, 4);
        let dkg = pq_dkg::new_session(&framework, nodes, secret_usage::usage_pilvi_dprf_12544_q318(), utf8(b""), all_keys(&ws));
        pq_dkr::new_session(&framework, dkg, nodes, all_keys(&ws));
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_vss)]
    /// Resharing to 21 nodes is rejected (committee limit 20).
    fun test_dkr_rejects_committee_above_20(framework: signer) {
        let ws = setup(&framework, 4);
        let dkg = completed_dkg(&framework, &ws, 4);
        let nodes = range(0, 21).map(|i| from_bcs::to_address(bcs::to_bytes(&((i as u256) + 0x1000))));
        pq_dkr::new_session(&framework, dkg, nodes, all_keys(&ws));
    }

    #[test(framework = @0x1)]
    /// The dual sessions pin both committees from the key set: a holder outside it (or with no
    /// key under its label) is NO_KEY in every segment it belongs to.
    fun test_dkr_pins_from_key_set(framework: signer) {
        let ws = setup(&framework, 7);
        let dkg = completed_dkg(&framework, &ws, 4);
        // Attempt 2: everyone but ws[1] (old and new committee) and ws[6] (new only) registers.
        range(0, 7).for_each(|i| {
            if (i != 1 && i != 6) pq_share_key::register(&ws[i], 2, pq_share_key::test_xwing_ek_bytes(2));
        });
        let set = pq_vss::key_set_snapshot(2, addrs(&ws, 0, 7));
        let dkr = pq_dkr::new_session(&framework, dkg, addrs(&ws, 0, 7), set);
        range(0, 5).for_each(|_| pq_dkr::touch(dkr));
        let no_key = pq_vss::no_key_epoch();
        let want = vector[2, no_key, 2, 2, 2, no_key, 2, 2, 2, 2, no_key];
        pq_dkr::vss_sessions_for_testing(dkr).for_each(|v| assert!(pq_vss::recipient_key_epochs(v) == want, 0));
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
