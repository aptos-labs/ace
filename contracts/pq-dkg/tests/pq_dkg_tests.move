// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::pq_dkg_tests {
    use std::option::{Option, none, some};
    use std::signer::address_of;
    use std::string::utf8;
    use std::vector::range;
    use aptos_framework::timestamp;
    use ace::live;
    use ace::pq_dkg;
    use ace::pq_vss;
    use ace::secret_usage;

    fun setup(framework: &signer, workers: &vector<signer>): vector<address> {
        timestamp::set_time_has_started_for_testing(framework);
        workers.map_ref(|w| address_of(w))
    }

    /// Every worker registered with attempt 0xec1.
    fun pins(workers: &vector<address>): vector<Option<address>> {
        workers.map_ref(|_| some(@0xec1))
    }

    fun touch_n(session: address, times: u64) {
        range(0, times).for_each(|_| pq_dkg::touch(session));
    }

    /// Sets the chain clock to exactly `micros` (must be later than now).
    fun set_time(micros: u64) {
        timestamp::update_global_time_for_test(micros);
    }

    /// A pq_dkg among the 4 workers with every VSS session created (VSS_IN_PROGRESS); returns
    /// (session, vss_sessions, dealing-phase deadline).
    fun started_dkg(framework: &signer, ws: &vector<signer>): (address, vector<address>, u64) {
        let workers = setup(framework, ws);
        let session = pq_dkg::new_session(framework, workers, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"), @0xec1, pins(&workers));
        touch_n(session, 5);
        let start = pq_dkg::vss_start_micros_for_testing(session);
        assert!(start == timestamp::now_microseconds(), 900);
        (session, pq_dkg::vss_sessions_for_testing(session), start + pq_vss::dealing_phase_micros())
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// n = 4 (f = 1, n - f = 3). Every dealer completes: DONE at once (no session open), long
    /// before the deadline, with Q = all four dealers (more than t = 2).
    fun test_dkg_early_finish_when_every_session_is_closed(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        live::init_for_testing();
        let ws = vector[a, b, c, d];
        let (session, vss, _) = started_dkg(&framework, &ws);
        assert!(vss.length() == 4, 0);
        range(0, 4).for_each(|i| assert!(pq_vss::dealer_of(vss[i]) == address_of(&ws[i]), 1));
        assert!(pq_vss::threshold(vss[0]) == 2, 2);
        range(0, 3).for_each(|i| pq_vss::deal_and_ack_for_testing(&ws[i], vss[i], &ws));
        pq_dkg::touch(session);
        assert!(!pq_dkg::completed(session) && !pq_dkg::failed(session), 3); // dealer 3 still open
        pq_vss::deal_and_ack_for_testing(&ws[3], vss[3], &ws);
        pq_dkg::touch(session);
        assert!(pq_dkg::completed(session), 4);
        let (sessions, qualified) = pq_dkg::vss_sessions_and_qualified(session);
        assert!(sessions == vss && qualified == vector[true, true, true, true], 5);
        let secret = pq_dkg::secret_of(session);
        assert!(secret_usage::secret_keypair_id(&secret) == session && secret_usage::secret_session(&secret) == session, 6);
        assert!(secret_usage::secret_expected_usage(&secret) == 16 && secret_usage::secret_note(&secret) == utf8(b"pq"), 7);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// Dealers 0, 1 and 3 complete (n - f = 3); dealer 2 deals but gets only 2 of 4 ACKs and
    /// cannot reveal (needs n - f = 3). Nothing finalizes before the deadline while dealer 2 is
    /// open; at the deadline DONE with Q = every successful session, and dealer 2's session is
    /// cancelled.
    fun test_dkg_finishes_at_deadline_and_cancels_open_sessions(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        live::init_for_testing();
        let ws = vector[a, b, c, d];
        let (session, vss, deadline) = started_dkg(&framework, &ws);
        pq_vss::deal_and_ack_for_testing(&ws[0], vss[0], &ws);
        pq_vss::deal_dummy_for_testing(&ws[2], vss[2]);
        pq_vss::on_share_holder_ack(&ws[0], vss[2]);
        pq_vss::on_share_holder_ack(&ws[1], vss[2]);
        pq_vss::deal_and_ack_for_testing(&ws[3], vss[3], &ws);
        pq_vss::deal_and_ack_for_testing(&ws[1], vss[1], &ws);
        pq_dkg::touch(session);
        assert!(!pq_dkg::completed(session) && !pq_dkg::failed(session), 0);
        set_time(deadline - 1);
        pq_dkg::touch(session);
        assert!(!pq_dkg::completed(session) && !pq_dkg::failed(session), 1);
        set_time(deadline);
        pq_dkg::touch(session);
        assert!(pq_dkg::completed(session), 2);
        let (_, qualified) = pq_dkg::vss_sessions_and_qualified(session);
        assert!(qualified == vector[true, true, false, true], 3);
        assert!(pq_vss::cancelled(vss[2]), 4);
        assert!(pq_vss::completed(vss[0]) && pq_vss::completed(vss[1]) && pq_vss::completed(vss[3]), 5);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// Only t = 2 dealers complete; the other two never deal. Before the deadline the DKG keeps
    /// waiting (the old rule finalized at t); at the deadline 2 < n - f = 3 successes: FAIL, and
    /// the open sessions are cancelled.
    fun test_dkg_fails_at_deadline_below_n_minus_f(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        live::init_for_testing();
        let ws = vector[a, b, c, d];
        let (session, vss, deadline) = started_dkg(&framework, &ws);
        pq_vss::deal_and_ack_for_testing(&ws[0], vss[0], &ws);
        pq_vss::deal_and_ack_for_testing(&ws[1], vss[1], &ws);
        pq_dkg::touch(session);
        assert!(!pq_dkg::completed(session) && !pq_dkg::failed(session), 0);
        set_time(deadline);
        pq_dkg::touch(session);
        assert!(pq_dkg::failed(session) && !pq_dkg::completed(session), 1);
        assert!(pq_vss::cancelled(vss[2]) && pq_vss::cancelled(vss[3]), 2);
        assert!(pq_vss::completed(vss[0]) && pq_vss::completed(vss[1]), 3);
        pq_dkg::touch(session); // terminal
        assert!(pq_dkg::failed(session), 4);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// One provably faulty dealer (FAILED) and three complete: no session open, DONE before the
    /// deadline with Q = the three.
    fun test_dkg_early_finish_with_a_failed_dealer(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        live::init_for_testing();
        let ws = vector[a, b, c, d];
        let (session, vss, _) = started_dkg(&framework, &ws);
        fail_dealer(&ws[0], vss[0], &ws);
        range(1, 4).for_each(|i| pq_vss::deal_and_ack_for_testing(&ws[i], vss[i], &ws));
        pq_dkg::touch(session);
        assert!(pq_dkg::completed(session), 0);
        let (_, qualified) = pq_dkg::vss_sessions_and_qualified(session);
        assert!(qualified == vector[false, true, true, true], 1);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10001, location = ace::secret_usage)]
    /// Usage bit 0 is not supported by this version.
    fun test_dkg_rejects_unsupported_usage(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        live::init_for_testing();
        let workers = setup(&framework, &vector[a, b, c, d]);
        pq_dkg::new_session(&framework, workers, 1, utf8(b""), @0xec1, pins(&workers));
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30002, location = ace::pq_dkg)]
    /// `secret_of` needs a completed session.
    fun test_secret_of_requires_done(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        live::init_for_testing();
        let workers = setup(&framework, &vector[a, b, c, d]);
        let session = pq_dkg::new_session(&framework, workers, 16, utf8(b""), @0xec1, pins(&workers));
        pq_dkg::secret_of(session);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_vss)]
    /// 21 workers: above the PQ committee limit of 20.
    fun test_dkg_rejects_committee_above_20(framework: signer) {
        live::init_for_testing();
        timestamp::set_time_has_started_for_testing(&framework);
        let workers = range(0, 21).map(|i| aptos_std::from_bcs::to_address(std::bcs::to_bytes(&((i as u256) + 0x1000))));
        let unpinned = workers.map_ref(|_| none());
        pq_dkg::new_session(&framework, workers, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b""), @0xec1, unpinned);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// Every VSS session pins exactly the pins the DKG was created with.
    fun test_dkg_pins_as_given(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        live::init_for_testing();
        let ws = vector[a, b, c, d];
        let workers = setup(&framework, &ws);
        let pins = vector[some(@0xec2), none(), some(@0xec2), some(@0xec2)];
        let session = pq_dkg::new_session(&framework, workers, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"), @0xec2, pins);
        touch_n(session, 5);
        pq_dkg::vss_sessions_for_testing(session).for_each(|v| {
            assert!(pq_vss::recipient_keys(v) == pins, 0);
        });
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10003, location = ace::pq_dkg)]
    /// One pin per worker.
    fun test_dkg_pins_length_checked(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        live::init_for_testing();
        let workers = setup(&framework, &vector[a, b, c, d]);
        pq_dkg::new_session(&framework, workers, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"), @0xec2, vector[some(@0xec2)]);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// FAIL as soon as fewer than n - f = 3 VSS sessions can still succeed, without waiting for
    /// the deadline: one FAILED dealer leaves 3 (not failed yet), two leave 2.
    fun test_dkg_fails_early_when_n_minus_f_is_out_of_reach(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        live::init_for_testing();
        let ws = vector[a, b, c, d];
        let (session, vss, deadline) = started_dkg(&framework, &ws);
        // Dealers 0 and 1 publish a z that does not match z_hash: provably faulty, FAILED.
        fail_dealer(&ws[0], vss[0], &ws);
        pq_vss::deal_and_ack_for_testing(&ws[3], vss[3], &ws);
        pq_dkg::touch(session);
        assert!(!pq_dkg::failed(session), 0);
        fail_dealer(&ws[1], vss[1], &ws);
        assert!(timestamp::now_microseconds() < deadline, 1);
        pq_dkg::touch(session);
        assert!(pq_dkg::failed(session) && !pq_dkg::completed(session), 2);
        assert!(pq_vss::cancelled(vss[2]) && pq_vss::completed(vss[3]), 3);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// The creator's cancel fails the DKG and cancels its open VSS sessions.
    fun test_dkg_cancel_cancels_vss(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        live::init_for_testing();
        let ws = vector[a, b, c, d];
        let workers = setup(&framework, &ws);
        let session = pq_dkg::new_session(&framework, workers, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"), @0xec1, pins(&workers));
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
        pq_vss::pass_ack_window_for_testing();
        let bad = range(0, 2).map(|_| ace::pq_rq::test_element(7));
        pq_vss::upload_z_for_testing(dealer, vss, 0, bad);
        assert!(pq_vss::failed(vss), 99);
    }
}
