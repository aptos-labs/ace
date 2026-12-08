// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::pq_vss_tests {
    use std::bcs;
    use std::hash::sha3_256;
    use std::signer::address_of;
    use std::vector::range;
    use aptos_framework::timestamp;
    use ace::pq_rq;
    use ace::pq_share_key;
    use ace::pq_vss;

    /// A full dealing generated off-chain-style: the dealer's polynomials and every opening.
    struct Dealing has drop {
        /// polys[m] = coefficients (t elements) of f^(m+1) for m < 49; polys[49] = r.
        polys: vector<vector<vector<u64>>>,
        /// openings[k][m] = polys[m](beta_k).
        openings: vector<vector<vector<u64>>>,
        salts: vector<vector<u8>>,
    }

    fun register_keys(holders: &vector<signer>) {
        holders.for_each_ref(|h| pq_share_key::register(h, 1, pq_share_key::test_xwing_ek_bytes(1)));
    }

    fun addrs(holders: &vector<signer>): vector<address> {
        holders.map_ref(|h| address_of(h))
    }

    fun make_dealing(seed: u64, n: u64, t: u64): Dealing {
        let num = pq_vss::opening_elements();
        let polys = range(0, num).map(|m| range(0, t).map(|l| pq_rq::test_element(seed * 1000 + m * 10 + l + 1)));
        let openings = range(0, n).map(|k| polys.map_ref(|p| pq_rq::eval_at_root(p, k)));
        let salts = range(0, n).map(|k| sha3_256(bcs::to_bytes(&(seed * 100 + k))));
        Dealing { polys, openings, salts }
    }

    /// z_l = r_l + sum_{m<49} d_m f^(m+1)_l, computed on the polynomial side (coefficients),
    /// independently of the chain's evaluation-side check.
    fun compute_z(dealing: &Dealing, ds: &vector<u256>, t: u64): vector<vector<u64>> {
        let num = pq_vss::opening_elements();
        let chunk = pq_vss::max_elements_per_tx();
        range(0, t).map(|l| {
            let acc = pq_rq::zero();
            let start = 0;
            while (start < num) {
                let end = if (start + chunk < num) start + chunk else num;
                let elems = range(start, end).map(|m| dealing.polys[m][l]);
                let scalars = range(start, end).map(|m| ds[m]);
                pq_rq::mul_acc_chunk(&mut acc, &elems, &scalars);
                start = end;
            };
            acc
        })
    }

    /// Commit + post z for `dealing`, using `commit_openings` for the commitments (normally the
    /// honest openings).
    fun deal(dealer: &signer, session: address, dealing: &Dealing, commit_openings: &vector<vector<vector<u64>>>, t: u64) {
        let n = commit_openings.length();
        let commitments = range(0, n).map(|k| pq_vss::commitment_for_testing(session, k, dealing.salts[k], &commit_openings[k]));
        let ct_digests = range(0, n).map(|k| sha3_256(bcs::to_bytes(&k)));
        pq_vss::commit_for_testing(dealer, session, commitments, ct_digests);
        let ds = pq_vss::challenge_scalars(session);
        pq_vss::post_z_for_testing(dealer, session, compute_z(dealing, &ds, t));
    }

    fun reveal_all_chunks(dealer: &signer, session: address, k: u64, salt: vector<u8>, opening: &vector<vector<u64>>) {
        let num = pq_vss::opening_elements();
        let chunk = pq_vss::max_elements_per_tx();
        let start = 0;
        while (start < num) {
            let end = if (start + chunk < num) start + chunk else num;
            let s = if (start == 0) salt else vector[];
            pq_vss::reveal_for_testing(dealer, session, k, start, s, range(start, end).map(|m| opening[m]));
            start = end;
        };
    }

    fun setup(framework: &signer, holders: &vector<signer>): address {
        timestamp::set_time_has_started_for_testing(framework);
        register_keys(holders);
        pq_vss::new_session(framework, @0xd0, addrs(holders))
    }

    // ── Threshold derivation ─────────────────────────────────────────────────

    #[test]
    fun test_derived_threshold() {
        assert!(pq_vss::derived_threshold(4) == 2, 0);
        assert!(pq_vss::derived_threshold(5) == 2, 1);
        assert!(pq_vss::derived_threshold(7) == 3, 2);
        assert!(pq_vss::derived_threshold(10) == 4, 3);
        assert!(pq_vss::derived_threshold(16) == 6, 4);
        assert!(pq_vss::derived_threshold(19) == 7, 5);
        assert!(pq_vss::derived_threshold(20) == 7, 6);
        assert!(pq_vss::derived_fault_bound(20) == 6, 7);
        // n >= t + 2f holds for every supported n.
        range(4, 21).for_each(|n| {
            let t = pq_vss::derived_threshold(n);
            assert!(n >= t + 2 * (t - 1), 100 + n);
        });
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_vss)]
    fun test_committee_above_20_rejected() {
        pq_vss::derived_threshold(21);
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_vss)]
    fun test_committee_below_4_rejected() {
        pq_vss::derived_threshold(3);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3)]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_vss)]
    fun test_new_session_rejects_small_committee(framework: signer, a: signer, b: signer, c: signer) {
        setup(&framework, &vector[a, b, c]);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10003, location = ace::pq_vss)]
    fun test_new_session_requires_share_keys(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        register_keys(&vector[a, b, c]);
        pq_vss::new_session(&framework, @0xd0, vector[@0xa1, @0xa2, @0xa3, address_of(&d)]);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3)]
    #[expected_failure(abort_code = 0x10002, location = ace::pq_vss)]
    fun test_new_session_rejects_duplicates(framework: signer, a: signer, b: signer, c: signer) {
        register_keys(&vector[a, b, c]);
        pq_vss::new_session(&framework, @0xd0, vector[@0xa1, @0xa2, @0xa3, @0xa1]);
    }

    // ── Happy path ───────────────────────────────────────────────────────────

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    fun test_all_ack(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        assert!(pq_vss::threshold(session) == 2, 0);
        let dealing = make_dealing(1, 4, 2);
        deal(&dealer, session, &dealing, &dealing.openings, 2);
        assert!(pq_vss::state_code(session) == pq_vss::state_recipient_ack(), 1);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        assert!(!pq_vss::completed(session), 2);
        pq_vss::on_share_holder_ack(&hs[3], session);
        assert!(pq_vss::completed(session), 3);
        assert!(pq_vss::ack_vec(session) == vector[1, 1, 1, 1], 4);
    }

    // ── Non-ACK -> public reveal ─────────────────────────────────────────────

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    fun test_non_ack_reveal_succeeds(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(2, 4, 2);
        deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[3], session);
        timestamp::fast_forward_seconds(11);
        // Recipient 2 (c, evaluation point beta_2 = X^32) did not ACK.
        reveal_all_chunks(&dealer, session, 2, dealing.salts[2], &dealing.openings[2]);
        assert!(pq_vss::completed(session), 0);
        assert!(pq_vss::ack_vec(session) == vector[1, 1, 0, 1], 1);
        assert!(pq_vss::get_revealed_element(session, 2, 49) == dealing.openings[2][49], 2);
        assert!(pq_vss::get_revealed_salt(session, 2) == dealing.salts[2], 3);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    fun test_tampered_reveal_fails_dealer(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(3, 4, 2);
        deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::on_share_holder_ack(&hs[3], session);
        timestamp::fast_forward_seconds(11);
        let bad = dealing.openings[1];
        let e = &mut bad[17];
        *e.borrow_mut(0) = e[0] ^ 1; // still canonical (limb 0 of coefficient 0)
        reveal_all_chunks(&dealer, session, 1, dealing.salts[1], &bad);
        assert!(pq_vss::failed(session), 0);
        assert!(!pq_vss::completed(session), 1);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// The commitment for recipient 3 opens correctly, but to values that are not z(beta_3):
    /// only the R_q relation check catches this.
    fun test_reveal_violating_z_relation_fails(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(4, 4, 2);
        let commit_openings = dealing.openings;
        commit_openings[3] = dealing.openings[0]; // recipient 3 gets beta_0's evaluations
        deal(&dealer, session, &dealing, &commit_openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        timestamp::fast_forward_seconds(11);
        reveal_all_chunks(&dealer, session, 3, dealing.salts[3], &commit_openings[3]);
        assert!(pq_vss::failed(session), 0);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30009, location = ace::pq_vss)]
    fun test_reveal_too_early(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(5, 4, 2);
        deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::reveal_for_testing(&dealer, session, 3, 0, dealing.salts[3], vector[dealing.openings[3][0]]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x3000a, location = ace::pq_vss)]
    /// n = 4, f = 1: revealing two openings would be more than f.
    fun test_reveal_needs_n_minus_f_acks(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(6, 4, 2);
        deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        timestamp::fast_forward_seconds(11);
        pq_vss::reveal_for_testing(&dealer, session, 3, 0, dealing.salts[3], vector[dealing.openings[3][0]]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x1000b, location = ace::pq_vss)]
    fun test_cannot_reveal_acked_recipient(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(7, 4, 2);
        deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        timestamp::fast_forward_seconds(11);
        pq_vss::reveal_for_testing(&dealer, session, 0, 0, dealing.salts[0], vector[dealing.openings[0][0]]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x1000c, location = ace::pq_vss)]
    fun test_reveal_chunks_must_be_in_order(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(8, 4, 2);
        deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        timestamp::fast_forward_seconds(11);
        pq_vss::reveal_for_testing(&dealer, session, 3, 0, dealing.salts[3], vector[dealing.openings[3][0]]);
        pq_vss::reveal_for_testing(&dealer, session, 3, 2, vector[], vector[dealing.openings[3][2]]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x50007, location = ace::pq_vss)]
    fun test_ack_from_non_holder(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(9, 4, 2);
        deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&dealer, session);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_rq)]
    fun test_non_canonical_z_rejected(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let commitments = range(0, 4).map(|k| sha3_256(bcs::to_bytes(&k)));
        pq_vss::commit_for_testing(&dealer, session, commitments, commitments);
        let e = pq_rq::zero();
        *e.borrow_mut(4) = 0xffffffffffffffff;
        pq_vss::post_z_for_testing(&dealer, session, vector[e, pq_rq::zero()]);
    }
}
