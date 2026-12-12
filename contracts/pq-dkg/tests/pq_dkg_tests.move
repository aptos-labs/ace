// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::pq_dkg_tests {
    use std::signer::address_of;
    use std::string::utf8;
    use std::vector::range;
    use aptos_framework::timestamp;
    use ace::pq_dkg;
    use ace::pq_share_key;
    use ace::pq_vss;
    use ace::secret_usage;

    fun setup(framework: &signer, workers: &vector<signer>): vector<address> {
        timestamp::set_time_has_started_for_testing(framework);
        workers.for_each_ref(|w| pq_share_key::register(w, 1, pq_share_key::test_xwing_ek_bytes(1)));
        workers.map_ref(|w| address_of(w))
    }

    fun key_set(workers: &vector<address>): pq_vss::KeySet {
        pq_vss::key_set_snapshot(1, *workers)
    }

    fun touch_n(session: address, times: u64) {
        range(0, times).for_each(|_| pq_dkg::touch(session));
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// Dealers 0 and 1 complete (all ACK); dealer 2 deals but only gets 2 of 4 ACKs and cannot
    /// reveal (needs n - f = 3); dealer 3 never deals. Q = {0, 1}.
    fun test_dkg_excludes_failing_dealers(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        let workers = setup(&framework, &ws);
        let session = pq_dkg::new_session(&framework, workers, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"), key_set(&workers));
        touch_n(session, 5);
        let vss = pq_dkg::vss_sessions_for_testing(session);
        assert!(vss.length() == 4, 0);
        range(0, 4).for_each(|i| assert!(pq_vss::dealer_of(vss[i]) == workers[i], 1));
        assert!(pq_vss::threshold(vss[0]) == 2, 2);

        pq_vss::deal_and_ack_for_testing(&ws[0], vss[0], &ws);
        pq_dkg::touch(session);
        assert!(!pq_dkg::completed(session), 3); // 1 < t = 2

        pq_vss::deal_dummy_for_testing(&ws[2], vss[2]);
        pq_vss::on_share_holder_ack(&ws[0], vss[2]);
        pq_vss::on_share_holder_ack(&ws[1], vss[2]);
        pq_vss::deal_and_ack_for_testing(&ws[1], vss[1], &ws);
        pq_dkg::touch(session);
        assert!(pq_dkg::completed(session), 4);
        let (sessions, qualified) = pq_dkg::vss_sessions_and_qualified(session);
        assert!(sessions == vss, 5);
        assert!(qualified == vector[true, true, false, false], 6);
        let (holders, t) = pq_dkg::params_for_resharing(session);
        assert!(holders == workers && t == 2, 7);
        let (kid, scheme, usage, _) = pq_dkg::keypair_id_scheme_usage_and_note(session);
        assert!(kid == session && scheme == secret_usage::group_scheme_none() && usage == 16, 8);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10003, location = ace::pq_dkg)]
    fun test_dkg_rejects_bls_usage(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let workers = setup(&framework, &vector[a, b, c, d]);
        pq_dkg::new_session(&framework, workers, secret_usage::usage_bls12381_threshold_vrf(), utf8(b""), key_set(&workers));
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_vss)]
    /// 21 workers: above the PQ committee limit of 20.
    fun test_dkg_rejects_committee_above_20(framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let workers = range(0, 21).map(|i| aptos_std::from_bcs::to_address(std::bcs::to_bytes(&((i as u256) + 0x1000))));
        pq_dkg::new_session(&framework, workers, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b""), pq_vss::empty_key_set(1));
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// Workers without a key in the key set are pinned NO_KEY in every VSS session.
    fun test_dkg_pins_from_key_set(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        let workers = setup(&framework, &ws);
        pq_share_key::register(&ws[0], 2, pq_share_key::test_xwing_ek_bytes(2));
        pq_share_key::register(&ws[2], 2, pq_share_key::test_xwing_ek_bytes(2));
        pq_share_key::register(&ws[3], 2, pq_share_key::test_xwing_ek_bytes(2));
        let set = pq_vss::key_set_snapshot(2, workers);
        pq_share_key::register(&ws[1], 2, pq_share_key::test_xwing_ek_bytes(2)); // too late
        let session = pq_dkg::new_session(&framework, workers, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"), set);
        touch_n(session, 5);
        let no_key = pq_vss::no_key_epoch();
        pq_dkg::vss_sessions_for_testing(session).for_each(|v| {
            assert!(pq_vss::recipient_key_epochs(v) == vector[2, no_key, 2, 2], 0);
        });
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// FAIL as soon as fewer than t = 2 VSS sessions can still complete.
    fun test_dkg_fails_when_too_few_sessions_can_complete(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        let workers = setup(&framework, &ws);
        let session = pq_dkg::new_session(&framework, workers, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"), key_set(&workers));
        touch_n(session, 5);
        let vss = pq_dkg::vss_sessions_for_testing(session);
        // Dealers 0, 1, 2 publish a z that does not match z_hash: provably faulty, FAILED.
        range(0, 3).for_each(|i| fail_dealer(&ws[i], vss[i], &ws));
        pq_dkg::touch(session);
        assert!(pq_dkg::failed(session) && !pq_dkg::completed(session), 0);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// Two failed dealers leave two sessions that may complete (t = 2): not failed yet.
    fun test_dkg_two_failed_dealers_not_yet_failed(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        let workers = setup(&framework, &ws);
        let session = pq_dkg::new_session(&framework, workers, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"), key_set(&workers));
        touch_n(session, 5);
        let vss = pq_dkg::vss_sessions_for_testing(session);
        fail_dealer(&ws[0], vss[0], &ws);
        fail_dealer(&ws[1], vss[1], &ws);
        pq_dkg::touch(session);
        assert!(!pq_dkg::failed(session), 0);
        pq_vss::deal_and_ack_for_testing(&ws[2], vss[2], &ws);
        pq_vss::deal_and_ack_for_testing(&ws[3], vss[3], &ws);
        pq_dkg::touch(session);
        assert!(pq_dkg::completed(session), 1);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// The creator's cancel fails the DKG and cancels its open VSS sessions.
    fun test_dkg_cancel_cancels_vss(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        let workers = setup(&framework, &ws);
        let session = pq_dkg::new_session(&framework, workers, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"), key_set(&workers));
        touch_n(session, 5);
        let vss = pq_dkg::vss_sessions_for_testing(session);
        pq_vss::deal_and_ack_for_testing(&ws[0], vss[0], &ws);
        pq_dkg::cancel(&framework, session);
        assert!(pq_dkg::failed(session), 0);
        assert!(pq_vss::completed(vss[0]), 1); // finished sessions stay finished
        assert!(pq_vss::cancelled(vss[1]) && pq_vss::cancelled(vss[3]), 2);
    }

    /// Dummy dealing; holders 0..2 ACK (3 of 4, within f = 1); after the ACK window the dealer
    /// uploads a z that does not match z_hash, which moves the session to FAILED.
    fun fail_dealer(dealer: &signer, vss: address, ws: &vector<signer>) {
        pq_vss::deal_dummy_for_testing(dealer, vss);
        range(0, 3).for_each(|i| pq_vss::on_share_holder_ack(&ws[i], vss));
        timestamp::fast_forward_seconds(11);
        let bad = range(0, 2).map(|_| ace::pq_rq::test_element(7));
        pq_vss::upload_z_for_testing(dealer, vss, 0, bad);
        assert!(pq_vss::failed(vss), 99);
    }
}
