// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::pq_vss_tests {
    use std::bcs;
    use std::hash::sha3_256;
    use std::option::{none, some};
    use std::signer::address_of;
    use std::vector::range;
    use aptos_framework::timestamp;
    use ace::pq_rq;
    use ace::pq_share_key;
    use ace::pq_vss;

    /// A full dealing generated off-chain-style: the dealer's polynomials and every opening.
    struct Dealing has drop {
        /// polys[m] = coefficients (t elements) of f^(m+1) for m < 54; polys[54] = r.
        polys: vector<vector<vector<u64>>>,
        /// openings[k][m] = polys[m](beta_k).
        openings: vector<vector<vector<u64>>>,
        salts: vector<vector<u8>>,
    }

    fun register_keys(holders: &vector<signer>) {
        holders.for_each_ref(|h| pq_share_key::register(h, @0xec1, pq_share_key::test_xwing_ek_bytes(1)));
    }

    fun addrs(holders: &vector<signer>): vector<address> {
        holders.map_ref(|h| address_of(h))
    }

    fun make_dealing(seed: u64, n: u64, t: u64): Dealing {
        make_dealing_revealing(seed, n, t, range(0, n))
    }

    /// As `make_dealing`, but only the positions in `revealed` get an opening (the rest stay empty
    /// and `deal` gives them a dummy commitment). Reveal tests use it to stay within the unit-test
    /// gas budget: a full single dealing of 4 x 55 elements plus a complete reveal exceeds it.
    fun make_dealing_revealing(seed: u64, n: u64, t: u64, revealed: vector<u64>): Dealing {
        let num = pq_vss::opening_elements();
        let polys = range(0, num).map(|m| range(0, t).map(|l| pq_rq::test_element(seed * 1000 + m * 10 + l + 1)));
        let openings = range(0, n).map(|k| {
            if (revealed.contains(&k)) polys.map_ref(|p| pq_rq::eval_at_root(p, k)) else vector[]
        });
        let salts = range(0, n).map(|k| sha3_256(bcs::to_bytes(&(seed * 100 + k))));
        Dealing { polys, openings, salts }
    }

    /// z_l = r_l + sum_{m<54} d_m f^(m+1)_l, computed on the polynomial side (coefficients),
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

    /// d_0..d_54 from a challenge seed (d_54 = 1), computed independently of the chain.
    fun scalars_from_seed(seed: vector<u8>): vector<u256> {
        range(0, pq_vss::opening_elements()).map(|m| {
            if (m == pq_vss::module_rank()) {
                1
            } else {
                let preimage = seed;
                preimage.append(bcs::to_bytes(&m));
                aptos_std::from_bcs::to_u256(sha3_256(preimage))
            }
        })
    }

    /// Single-mode challenge, as a dealer computes it before committing.
    fun single_scalars(session: address, commitments: &vector<vector<u8>>): vector<u256> {
        let preimage = b"ACE-PQVSS-v1/challenge";
        preimage.append(bcs::to_bytes(&session));
        commitments.for_each_ref(|c| preimage.append(*c));
        scalars_from_seed(sha3_256(preimage))
    }

    /// z_hash = SHA3-256("ACE-PQVSS-v1/z-hash" || BCS(session) || BCS(z)), computed independently.
    fun z_hash_of(session: address, z: &vector<vector<u64>>): vector<u8> {
        let preimage = b"ACE-PQVSS-v1/z-hash";
        preimage.append(bcs::to_bytes(&session));
        preimage.append(bcs::to_bytes(z));
        sha3_256(preimage)
    }

    /// Commit for `dealing`, using `commit_openings` for the commitments (normally the honest
    /// openings; an empty opening gets a dummy commitment), together with H(z). z stays off chain;
    /// it is returned for the reveal path.
    fun deal(dealer: &signer, session: address, dealing: &Dealing, commit_openings: &vector<vector<vector<u64>>>, t: u64): vector<vector<u64>> {
        let n = commit_openings.length();
        let commitments = range(0, n).map(|k| {
            if (commit_openings[k].is_empty()) sha3_256(bcs::to_bytes(&k))
            else pq_vss::commitment_for_testing(session, k, dealing.salts[k], &commit_openings[k])
        });
        let ct_digests = range(0, n).map(|k| sha3_256(bcs::to_bytes(&k)));
        let ds = single_scalars(session, &commitments);
        let z = compute_z(dealing, &ds, t);
        pq_vss::commit_for_testing(dealer, session, commitments, ct_digests, z_hash_of(session, &z));
        assert!(pq_vss::challenge_scalars(session) == ds, 1003);
        z
    }

    /// Reveal path, step 1: upload z in chunks of at most MAX_ELEMENTS_PER_TX.
    fun upload_z(dealer: &signer, session: address, z: &vector<vector<u64>>) {
        let len = z.length();
        let chunk = pq_vss::max_elements_per_tx();
        let start = 0;
        while (start < len) {
            let end = if (start + chunk < len) start + chunk else len;
            pq_vss::upload_z_for_testing(dealer, session, start, range(start, end).map(|l| z[l]));
            start = end;
        };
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
        pq_share_key::setup_for_testing();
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
        pq_share_key::setup_for_testing();
        pq_vss::derived_threshold(21);
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_vss)]
    fun test_committee_below_4_rejected() {
        pq_share_key::setup_for_testing();
        pq_vss::derived_threshold(3);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3)]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_vss)]
    fun test_new_session_rejects_small_committee(framework: signer, a: signer, b: signer, c: signer) {
        pq_share_key::setup_for_testing();
        setup(&framework, &vector[a, b, c]);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10003, location = ace::pq_vss)]
    fun test_new_session_requires_share_keys(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        register_keys(&vector[a, b, c]);
        pq_vss::new_session(&framework, @0xd0, vector[@0xa1, @0xa2, @0xa3, address_of(&d)]);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3)]
    #[expected_failure(abort_code = 0x10002, location = ace::pq_vss)]
    fun test_new_session_rejects_duplicates(framework: signer, a: signer, b: signer, c: signer) {
        pq_share_key::setup_for_testing();
        register_keys(&vector[a, b, c]);
        pq_vss::new_session(&framework, @0xd0, vector[@0xa1, @0xa2, @0xa3, @0xa1]);
    }

    // ── Happy path ───────────────────────────────────────────────────────────

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    fun test_all_ack(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        assert!(pq_vss::threshold(session) == 2, 0);
        let dealing = make_dealing(1, 4, 2);
        deal(&dealer, session, &dealing, &dealing.openings, 2);
        // One commit transaction opens the ACK window; z never goes on chain.
        assert!(pq_vss::state_code(session) == pq_vss::state_recipient_ack(), 1);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        assert!(!pq_vss::completed(session), 2);
        pq_vss::on_share_holder_ack(&hs[3], session);
        assert!(pq_vss::completed(session), 3);
        assert!(pq_vss::ack_vec(session) == vector[1, 1, 1, 1], 4);
        assert!(pq_vss::num_z_uploaded(session) == 0, 5);
    }

    // ── Non-ACK -> public reveal ─────────────────────────────────────────────

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    fun test_non_ack_reveal_succeeds(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing_revealing(2, 4, 2, vector[2]);
        let z = deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[3], session);
        pq_vss::pass_ack_window_for_testing();
        // Recipient 2 (c, evaluation point beta_2 = X^32) did not ACK.
        upload_z(&dealer, session, &z);
        assert!(pq_vss::num_z_uploaded(session) == 2 && pq_vss::get_z_element(session, 1) == z[1], 4);
        assert!(pq_vss::state_code(session) == pq_vss::state_dealer_reveal(), 5);
        reveal_all_chunks(&dealer, session, 2, dealing.salts[2], &dealing.openings[2]);
        assert!(pq_vss::completed(session), 0);
        assert!(pq_vss::ack_vec(session) == vector[1, 1, 0, 1], 1);
        assert!(pq_vss::get_revealed_element(session, 2, 54) == dealing.openings[2][54], 2);
        assert!(pq_vss::get_revealed_salt(session, 2) == dealing.salts[2], 3);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    fun test_tampered_reveal_fails_dealer(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing_revealing(3, 4, 2, vector[1]);
        let z = deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::on_share_holder_ack(&hs[3], session);
        pq_vss::pass_ack_window_for_testing();
        upload_z(&dealer, session, &z);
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
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing_revealing(4, 4, 2, vector[0]);
        let commit_openings = dealing.openings;
        commit_openings[3] = dealing.openings[0]; // recipient 3 gets beta_0's evaluations
        let z = deal(&dealer, session, &dealing, &commit_openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::pass_ack_window_for_testing();
        upload_z(&dealer, session, &z);
        reveal_all_chunks(&dealer, session, 3, dealing.salts[3], &commit_openings[3]);
        assert!(pq_vss::failed(session), 0);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30009, location = ace::pq_vss)]
    /// Exactly at the end of the ACK window it is still too early: the window must have passed.
    fun test_reveal_too_early(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(5, 4, 2);
        let z = deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        timestamp::fast_forward_seconds(pq_vss::ack_window_micros() / 1_000_000);
        pq_vss::upload_z_for_testing(&dealer, session, 0, vector[z[0]]); // opens the reveal phase
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x3000a, location = ace::pq_vss)]
    /// n = 4, f = 1: revealing two openings would be more than f.
    fun test_reveal_needs_n_minus_f_acks(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(6, 4, 2);
        let z = deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::pass_ack_window_for_testing();
        pq_vss::upload_z_for_testing(&dealer, session, 0, vector[z[0]]); // opens the reveal phase
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x1000b, location = ace::pq_vss)]
    fun test_cannot_reveal_acked_recipient(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(7, 4, 2);
        let z = deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::pass_ack_window_for_testing();
        upload_z(&dealer, session, &z);
        pq_vss::reveal_for_testing(&dealer, session, 0, 0, dealing.salts[0], vector[dealing.openings[0][0]]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x1000c, location = ace::pq_vss)]
    fun test_reveal_chunks_must_be_in_order(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(8, 4, 2);
        let z = deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::pass_ack_window_for_testing();
        upload_z(&dealer, session, &z);
        pq_vss::reveal_for_testing(&dealer, session, 3, 0, dealing.salts[3], vector[dealing.openings[3][0]]);
        pq_vss::reveal_for_testing(&dealer, session, 3, 2, vector[], vector[dealing.openings[3][2]]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x50007, location = ace::pq_vss)]
    fun test_ack_from_non_holder(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(9, 4, 2);
        deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&dealer, session);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_rq)]
    fun test_non_canonical_z_rejected(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::pass_ack_window_for_testing();
        let e = pq_rq::zero();
        *e.borrow_mut(4) = 0xffffffffffffffff;
        pq_vss::upload_z_for_testing(&dealer, session, 0, vector[e, pq_rq::zero()]);
    }

    // ── z by hash ────────────────────────────────────────────────────────────

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// The uploaded z does not match z_hash (one element changed, still canonical): the dealer
    /// committed to a z it does not produce, so the session FAILS without any opening revealed.
    fun test_wrong_z_fails_dealer(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        let dealing = make_dealing(10, 4, 2);
        let z = deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::pass_ack_window_for_testing();
        let wrong = z;
        let e = &mut wrong[1];
        *e.borrow_mut(0) = e[0] ^ 1;
        upload_z(&dealer, session, &wrong);
        assert!(pq_vss::failed(session) && !pq_vss::completed(session), 0);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_vss)]
    /// After a mismatching z the session is FAILED and accepts no reveal.
    fun test_reveal_after_wrong_z_rejected(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::pass_ack_window_for_testing();
        let one = pq_rq::zero();
        *one.borrow_mut(0) = 1;
        pq_vss::upload_z_for_testing(&dealer, session, 0, vector[pq_rq::zero(), one]); // dummy z is all zero
        assert!(pq_vss::failed(session), 0);
        pq_vss::reveal_for_testing(&dealer, session, 3, 0, sha3_256(b"salt"), vector[pq_rq::zero()]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30010, location = ace::pq_vss)]
    /// A reveal needs all of z uploaded first.
    fun test_reveal_requires_full_z(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::pass_ack_window_for_testing();
        pq_vss::upload_z_for_testing(&dealer, session, 0, vector[pq_rq::zero()]); // 1 of t = 2
        pq_vss::reveal_for_testing(&dealer, session, 3, 0, sha3_256(b"salt"), vector[pq_rq::zero()]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10011, location = ace::pq_vss)]
    fun test_z_chunks_must_be_in_order(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::pass_ack_window_for_testing();
        pq_vss::upload_z_for_testing(&dealer, session, 1, vector[pq_rq::zero()]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10011, location = ace::pq_vss)]
    /// z is uploaded once per session, not once per revealed recipient.
    fun test_z_uploaded_once(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::pass_ack_window_for_testing();
        pq_vss::upload_dummy_z_for_testing(&dealer, session);
        assert!(pq_vss::num_z_uploaded(session) == 2 && !pq_vss::failed(session), 0);
        pq_vss::upload_z_for_testing(&dealer, session, 2, vector[pq_rq::zero()]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3)]
    #[expected_failure(abort_code = 0x10006, location = ace::pq_vss)]
    fun test_commit_requires_32_byte_z_hash(framework: signer, dealer: signer, a: signer, b: signer, c: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c];
        register_keys(&hs);
        timestamp::set_time_has_started_for_testing(&framework);
        let d = aptos_framework::account::create_signer_for_test(@0xa4);
        pq_share_key::register(&d, @0xec1, pq_share_key::test_xwing_ek_bytes(1));
        let session = pq_vss::new_session(&framework, @0xd0, vector[@0xa1, @0xa2, @0xa3, @0xa4]);
        let digests = range(0, 4).map(|k| sha3_256(bcs::to_bytes(&k)));
        pq_vss::commit_for_testing(&dealer, session, digests, digests, b"too short");
    }

    #[test]
    /// Known answer for z_hash with session = @0xdead, z = [test_element(1), test_element(2)]
    /// (computed independently in Python; preimage 20536 bytes).
    fun test_z_hash_known_answer() {
        pq_share_key::setup_for_testing();
        let z = vector[pq_rq::test_element(1), pq_rq::test_element(2)];
        let expected = x"06ca272cc523e604df279a9cd7d284c9c33acf654ce37ecde04246c29517eb08";
        assert!(pq_vss::z_hash_for_testing(@0xdead, &z) == expected, 0);
        assert!(z_hash_of(@0xdead, &z) == expected, 1);
    }

    // ── Key-set sessions (pq_dkg / pq_dkr after epoch_change AWAIT_KEYS) ─────

    /// a: epoch changes 0xec1, 0xec2; b: 0xec1, 0xec3; c: 0xec1 (stale); d: none. Session
    /// pinned from the key set of attempt 0xec2 (snapshot taken now).
    fun setup_key_set(framework: &signer, hs: &vector<signer>): address {
        timestamp::set_time_has_started_for_testing(framework);
        pq_share_key::register(&hs[0], @0xec1, pq_share_key::test_xwing_ek_bytes(1));
        pq_share_key::register(&hs[0], @0xec2, pq_share_key::test_xwing_ek_bytes(2));
        pq_share_key::register(&hs[1], @0xec1, pq_share_key::test_xwing_ek_bytes(1));
        pq_share_key::register(&hs[1], @0xec3, pq_share_key::test_xwing_ek_bytes(3));
        pq_share_key::register(&hs[2], @0xec1, pq_share_key::test_xwing_ek_bytes(1));
        let set = pq_vss::key_set_snapshot(@0xec2, addrs(hs));
        pq_vss::new_session_with_pins(framework, @0xd0, addrs(hs), pq_vss::key_set_pins(&set, &addrs(hs)))
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// The key set pins a holder only if it has a key for exactly the attempt's epoch change: a
    /// stale key (c), a key for another epoch change (b) or no key (d) pins none. Unpinned
    /// positions count as non-ACKers: three of them exceed the cap f = 1, so the session cannot
    /// take the reveal path.
    fun test_key_set_pins_exact_epoch_change_only(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup_key_set(&framework, &hs);
        assert!(pq_vss::recipient_keys(session) == vector[some(@0xec2), none(), none(), none()], 1);
        let dealing = make_dealing(7, 4, 2);
        let z = deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::pass_ack_window_for_testing();
        assert!(!pq_vss::completed(session), 2);
        assert!(pq_vss::state_code(session) == pq_vss::state_recipient_ack(), 3);
        assert!(z.length() == 2, 4);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3)]
    /// Key-set lookups: a node outside the set, or without a key, gets none; a later
    /// registration does not change a snapshot already taken.
    fun test_key_set_snapshot_ignores_late_registration(framework: signer, a: signer, b: signer, c: signer) {
        pq_share_key::setup_for_testing();
        timestamp::set_time_has_started_for_testing(&framework);
        let hs = vector[a, b, c];
        pq_share_key::register(&hs[0], @0xec5, pq_share_key::test_xwing_ek_bytes(5));
        let set = pq_vss::key_set_snapshot(@0xec5, vector[address_of(&hs[0]), address_of(&hs[1])]);
        pq_share_key::register(&hs[1], @0xec5, pq_share_key::test_xwing_ek_bytes(5)); // late
        assert!(pq_vss::key_set_pins(&set, &addrs(&hs)) == vector[some(@0xec5), none(), none()], 0);
        assert!(pq_vss::key_set_count(&set, &addrs(&hs)) == 1, 1);
        assert!(pq_vss::key_set_epoch_change(&set) == @0xec5, 2);
        let (epoch_change, nodes, has_key) = pq_vss::key_set_fields(&set);
        assert!(epoch_change == @0xec5 && nodes.length() == 2 && has_key == vector[true, false], 3);
        assert!(pq_vss::key_set_pins(&pq_vss::empty_key_set(@0xec5), &addrs(&hs)) == vector[none(), none(), none()], 4);
    }

    #[test(a = @0xa1)]
    #[expected_failure(abort_code = 0x10013, location = ace::pq_vss)]
    /// `@0x0` names no attempt, so it cannot be a key set.
    fun test_key_set_rejects_zero_epoch_change(a: signer) {
        pq_share_key::setup_for_testing();
        pq_vss::key_set_snapshot(@0x0, vector[address_of(&a)]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// One unpinned holder (within the cap) is revealed publicly and the session completes.
    fun test_key_set_single_unpinned_holder_revealed(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        timestamp::set_time_has_started_for_testing(&framework);
        register_keys(&hs);
        pq_share_key::register(&hs[0], @0xec2, pq_share_key::test_xwing_ek_bytes(2));
        pq_share_key::register(&hs[1], @0xec2, pq_share_key::test_xwing_ek_bytes(2));
        pq_share_key::register(&hs[3], @0xec2, pq_share_key::test_xwing_ek_bytes(2));
        let set = pq_vss::key_set_snapshot(@0xec2, addrs(&hs));
        let session = pq_vss::new_session_with_pins(&framework, @0xd0, addrs(&hs), pq_vss::key_set_pins(&set, &addrs(&hs)));
        assert!(pq_vss::recipient_keys(session) == vector[some(@0xec2), some(@0xec2), none(), some(@0xec2)], 0);
        let dealing = make_dealing_revealing(8, 4, 2, vector[2]);
        let z = deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::ack_for_testing(session, &hs);
        pq_vss::pass_ack_window_for_testing();
        upload_z(&dealer, session, &z);
        reveal_all_chunks(&dealer, session, 2, dealing.salts[2], &dealing.openings[2]);
        assert!(pq_vss::completed(session), 1);
        assert!(pq_vss::ack_vec(session) == vector[1, 1, 0, 1], 2);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30012, location = ace::pq_vss)]
    /// A holder whose position pins no key cannot ACK, even if it has (stale) key material.
    fun test_unpinned_holder_cannot_ack(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup_key_set(&framework, &hs);
        let dealing = make_dealing(9, 4, 2);
        deal(&dealer, session, &dealing, &dealing.openings, 2);
        pq_vss::on_share_holder_ack(&hs[2], session);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10013, location = ace::pq_vss)]
    /// The pin vector must have one entry per holder.
    fun test_pins_length_checked(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        timestamp::set_time_has_started_for_testing(&framework);
        pq_vss::new_session_with_pins(&framework, @0xd0, addrs(&hs), vector[some(@0xec1), some(@0xec1), some(@0xec1)]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    #[expected_failure(abort_code = 0x30012, location = ace::pq_vss)]
    /// Dual key-set session: each position is pinned from the key set independently; an unpinned
    /// new-segment position cannot ACK.
    fun test_dual_key_set_pins_and_unpinned_ack(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        timestamp::set_time_has_started_for_testing(&framework);
        register_keys(&ws);
        range(0, 8).for_each(|k| pq_share_key::register(&ws[k], @0xec4, pq_share_key::test_xwing_ek_bytes(4)));
        let all = addrs(&ws);
        let old = range(0, 4).map(|k| all[k]);
        let new = range(2, 9).map(|k| all[k]);
        let set = pq_vss::key_set_snapshot(@0xec4, all);
        let both = old;
        both.append(new);
        let session = pq_vss::new_dual_session_with_pins(&framework, @0xd0, old, new, pq_vss::key_set_pins(&set, &both));
        // i (only in the new committee, position 10) has only its stale key for 0xec1.
        let pins = range(0, 10).map(|_| some(@0xec4));
        pins.push_back(none());
        assert!(pq_vss::recipient_keys(session) == pins, 0);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        pq_vss::on_share_holder_ack_at(&ws[8], session, 10);
    }

    // ── Dual (two-segment) sessions ──────────────────────────────────────────
    //
    // Old committee [a, b, c, d] (n = 4, t = 2, f = 1); new committee [c, d, e, f, g, h, i]
    // (n' = 7, t' = 3, f' = 2). Positions: a..d are 0..3, the new segment c..i is 4..10, so
    // c holds positions 2 and 4 and d holds 3 and 5. z has t + t' - 1 = 4 elements.

    /// Dual dealing: polys[m] = [c0, a_1..a_{t-1}, b_1..b_{t'-1}] (the dual z layout), so
    /// `compute_z` applies unchanged. openings[i] = (c0, a..)(beta_i) for old positions i,
    /// openings[n + k] = (c0, b..)(beta_k) for new ones. Only the positions in `revealed` get an
    /// opening (the rest stay empty and get a dummy commitment), which keeps tests cheap.
    fun make_dual_dealing(seed: u64, n: u64, t: u64, n_new: u64, t_new: u64, revealed: vector<u64>): Dealing {
        let num = pq_vss::opening_elements();
        let len = t + t_new - 1;
        let polys = range(0, num).map(|m| range(0, len).map(|l| pq_rq::test_element(seed * 10000 + m * 20 + l + 1)));
        let openings = range(0, n + n_new).map(|p| {
            if (!revealed.contains(&p)) {
                vector[]
            } else if (p < n) {
                polys.map_ref(|poly| pq_rq::eval_at_root(&a_part(poly, t), p))
            } else {
                polys.map_ref(|poly| pq_rq::eval_at_root(&b_part(poly, t, t_new), p - n))
            }
        });
        let salts = range(0, n + n_new).map(|p| sha3_256(bcs::to_bytes(&(seed * 100 + p))));
        Dealing { polys, openings, salts }
    }

    fun a_part(p: &vector<vector<u64>>, t: u64): vector<vector<u64>> {
        range(0, t).map(|l| p[l])
    }

    fun b_part(p: &vector<vector<u64>>, t: u64, t_new: u64): vector<vector<u64>> {
        let out = vector[p[0]];
        range(t, t + t_new - 1).for_each(|l| out.push_back(p[l]));
        out
    }

    /// Commit (real commitments where an opening exists, dummy elsewhere) with H(z); returns z.
    /// The dual challenge is computed here independently of the chain.
    fun deal_dual(dealer: &signer, session: address, dealing: &Dealing, commit_openings: &vector<vector<vector<u64>>>, z_len: u64): vector<vector<u64>> {
        let n = commit_openings.length();
        let commitments = range(0, n).map(|p| {
            if (commit_openings[p].is_empty()) sha3_256(bcs::to_bytes(&p))
            else pq_vss::commitment_for_testing(session, p, dealing.salts[p], &commit_openings[p])
        });
        let ct_digests = range(0, n).map(|p| sha3_256(bcs::to_bytes(&p)));
        let (n_old, t, n_new, t_new) = pq_vss::dual_layout(session);
        let preimage = b"ACE-PQVSS-v1/dual-challenge";
        preimage.append(bcs::to_bytes(&session));
        preimage.append(bcs::to_bytes(&n_old));
        preimage.append(bcs::to_bytes(&n_new));
        preimage.append(bcs::to_bytes(&t));
        preimage.append(bcs::to_bytes(&t_new));
        commitments.for_each_ref(|c| preimage.append(*c));
        let ds = scalars_from_seed(sha3_256(preimage));
        let z = compute_z(dealing, &ds, z_len);
        pq_vss::commit_for_testing(dealer, session, commitments, ct_digests, z_hash_of(session, &z));
        assert!(pq_vss::challenge_scalars(session) == ds, 1004);
        z
    }

    /// Registers keys for all 9 signers [a..i] and creates the dual session old = [a, b, c, d],
    /// new = [c, d, e, f, g, h, i].
    fun setup_dual(framework: &signer, ws: &vector<signer>): address {
        timestamp::set_time_has_started_for_testing(framework);
        register_keys(ws);
        let all = addrs(ws);
        pq_vss::new_dual_session(framework, @0xd0, range(0, 4).map(|i| all[i]), range(2, 9).map(|i| all[i]))
    }

    /// ACK every position in `positions` (by whoever holds it).
    fun ack_positions(session: address, ws: &vector<signer>, positions: vector<u64>) {
        // Position p -> signer index: old p -> p, new p = 4 + k -> 2 + k.
        positions.for_each(|p| {
            let w = if (p < 4) p else p - 2;
            pq_vss::on_share_holder_ack_at(&ws[w], session, p);
        });
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    fun test_dual_layout_and_all_ack(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        let session = setup_dual(&framework, &ws);
        assert!(pq_vss::is_dual(session), 0);
        let (n, t, n_new, t_new) = pq_vss::dual_layout(session);
        assert!(n == 4 && t == 2 && n_new == 7 && t_new == 3, 1);
        assert!(pq_vss::threshold(session) == 2, 2);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        assert!(pq_vss::state_code(session) == pq_vss::state_recipient_ack(), 3);
        ack_positions(session, &ws, vector[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert!(!pq_vss::completed(session), 4);
        ack_positions(session, &ws, vector[10]);
        assert!(pq_vss::completed(session), 6);
        assert!(pq_vss::ack_vec(session) == range(0, 11).map(|_| 1), 7);
    }

    #[test(framework = @0x1, dealer = @0xd0)]
    /// n = 7 (t = 3) and n' = 10 (t' = 4): z has 6 elements. Off chain in the normal path; on
    /// the reveal path it is uploaded in two chunks and checked against z_hash after the last.
    fun test_dual_z_length_and_chunked_upload(framework: signer, dealer: signer) {
        pq_share_key::setup_for_testing();
        timestamp::set_time_has_started_for_testing(&framework);
        let ws = range(0, 12).map(|j| aptos_framework::account::create_signer_for_test(aptos_std::from_bcs::to_address(bcs::to_bytes(&((j as u256) + 0xb00)))));
        ws.for_each_ref(|w| pq_share_key::register(w, @0xec1, pq_share_key::test_xwing_ek_bytes(1)));
        let all = addrs(&ws);
        let session = pq_vss::new_dual_session(&framework, @0xd0, range(0, 7).map(|j| all[j]), range(2, 12).map(|j| all[j]));
        let (n, t, n_new, t_new) = pq_vss::dual_layout(session);
        assert!(n == 7 && t == 3 && n_new == 10 && t_new == 4, 0);
        assert!(pq_vss::z_length_for_testing(session) == 6, 1);
        let z = range(0, 6).map(|l| pq_rq::test_element(500 + l));
        let digests = range(0, 17).map(|p| sha3_256(bcs::to_bytes(&p)));
        pq_vss::commit_for_testing(&dealer, session, digests, digests, z_hash_of(session, &z));
        assert!(pq_vss::state_code(session) == pq_vss::state_recipient_ack(), 2);
        // Every position ACKs except the last new one (16, held by ws[11]).
        range(0, 16).for_each(|p| {
            let w = if (p < 7) p else p - 5;
            pq_vss::on_share_holder_ack_at(&ws[w], session, p);
        });
        pq_vss::pass_ack_window_for_testing();
        pq_vss::upload_z_for_testing(&dealer, session, 0, range(0, 5).map(|l| z[l]));
        assert!(pq_vss::num_z_uploaded(session) == 5 && pq_vss::state_code(session) == pq_vss::state_dealer_reveal(), 3);
        pq_vss::upload_z_for_testing(&dealer, session, 5, vector[z[5]]);
        assert!(pq_vss::num_z_uploaded(session) == 6 && !pq_vss::failed(session), 4);
        assert!(pq_vss::get_z_element(session, 5) == z[5], 5);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    /// Old position 1 (b) does not ACK. Its reveal verifies against (z_0, za_1)(beta_1).
    fun test_dual_reveal_old_segment_succeeds(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        let session = setup_dual(&framework, &ws);
        let dealing = make_dual_dealing(12, 4, 2, 7, 3, vector[1]);
        let z = deal_dual(&dealer, session, &dealing, &dealing.openings, 4);
        ack_positions(session, &ws, vector[0, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        pq_vss::pass_ack_window_for_testing();
        upload_z(&dealer, session, &z);
        reveal_all_chunks(&dealer, session, 1, dealing.salts[1], &dealing.openings[1]);
        assert!(pq_vss::completed(session), 0);
        assert!(pq_vss::ack_vec(session) == vector[1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1], 1);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    /// New position 9 (h, beta_5) does not ACK. Its reveal verifies against
    /// (z_0, zb_1, zb_2)(beta_5), i.e. z_0 plus the tail z[2..4).
    fun test_dual_reveal_new_segment_succeeds(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        let session = setup_dual(&framework, &ws);
        let dealing = make_dual_dealing(14, 4, 2, 7, 3, vector[9]);
        let z = deal_dual(&dealer, session, &dealing, &dealing.openings, 4);
        ack_positions(session, &ws, vector[0, 1, 2, 3, 4, 5, 6, 7, 8, 10]);
        pq_vss::pass_ack_window_for_testing();
        upload_z(&dealer, session, &z);
        reveal_all_chunks(&dealer, session, 9, dealing.salts[9], &dealing.openings[9]);
        assert!(pq_vss::completed(session), 0);
        assert!(pq_vss::ack_vec(session) == vector[1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1], 1);
        assert!(pq_vss::get_revealed_element(session, 9, 54) == dealing.openings[9][54], 2);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    /// The dealer gives the new committee b with b(0) != a(0) (and commits to those openings).
    /// z carries only one constant term, so the reveal of new position 7 (f) fails the R_q check.
    fun test_dual_inconsistent_constant_fails(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        let session = setup_dual(&framework, &ws);
        let dealing = make_dual_dealing(13, 4, 2, 7, 3, vector[]);
        let commit_openings = dealing.openings;
        commit_openings[7] = range(0, pq_vss::opening_elements()).map(|m| {
            let shifted = b_part(&dealing.polys[m], 2, 3);
            shifted[0] = pq_rq::test_element(777 + m); // a different constant term
            pq_rq::eval_at_root(&shifted, 3)
        });
        let z = deal_dual(&dealer, session, &dealing, &commit_openings, 4);
        ack_positions(session, &ws, vector[0, 1, 2, 3, 4, 5, 6, 8, 9, 10]);
        pq_vss::pass_ack_window_for_testing();
        upload_z(&dealer, session, &z);
        reveal_all_chunks(&dealer, session, 7, dealing.salts[7], &commit_openings[7]);
        assert!(pq_vss::failed(session), 0);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    /// One old and two new non-ACKers: 3 in total, more than f = 1 or f' = 2 alone, but within
    /// the cap of each segment, so the reveal may start.
    fun test_dual_reveal_caps_are_per_segment(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        let session = setup_dual(&framework, &ws);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        ack_positions(session, &ws, vector[0, 2, 3, 4, 6, 7, 8, 10]);
        pq_vss::pass_ack_window_for_testing();
        pq_vss::upload_dummy_z_for_testing(&dealer, session);
        pq_vss::reveal_for_testing(&dealer, session, 5, 0, sha3_256(b"salt"), vector[pq_rq::zero()]);
        assert!(pq_vss::state_code(session) == pq_vss::state_dealer_reveal(), 0);
        assert!(pq_vss::has_revealed_element(session, 5, 0), 1);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    #[expected_failure(abort_code = 0x3000a, location = ace::pq_vss)]
    /// Two old non-ACKers exceed f = 1, although the new segment is complete.
    fun test_dual_old_segment_reveal_cap(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        let session = setup_dual(&framework, &ws);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        ack_positions(session, &ws, vector[2, 3, 4, 5, 6, 7, 8, 9, 10]);
        pq_vss::pass_ack_window_for_testing();
        pq_vss::upload_z_for_testing(&dealer, session, 0, vector[pq_rq::zero()]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    #[expected_failure(abort_code = 0x3000a, location = ace::pq_vss)]
    /// Three new non-ACKers exceed f' = 2, although the old segment is complete.
    fun test_dual_new_segment_reveal_cap(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        let session = setup_dual(&framework, &ws);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        ack_positions(session, &ws, vector[0, 1, 2, 3, 7, 8, 9, 10]);
        pq_vss::pass_ack_window_for_testing();
        pq_vss::upload_z_for_testing(&dealer, session, 0, vector[pq_rq::zero()]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    /// Pins the dual Fiat-Shamir preimage: domain, session, n, n', t, t', then all n + n'
    /// commitments, old segment first.
    fun test_dual_challenge_seed_format(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        let session = setup_dual(&framework, &ws);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        let preimage = b"ACE-PQVSS-v1/dual-challenge";
        preimage.append(bcs::to_bytes(&session));
        preimage.append(bcs::to_bytes(&4u64));
        preimage.append(bcs::to_bytes(&7u64));
        preimage.append(bcs::to_bytes(&2u64));
        preimage.append(bcs::to_bytes(&3u64));
        range(0, 11).for_each(|p| preimage.append(sha3_256(bcs::to_bytes(&p)))); // dummy c_p
        let seed = sha3_256(preimage);
        let ds = pq_vss::challenge_scalars(session);
        let s0 = seed;
        s0.append(bcs::to_bytes(&0u64));
        let s53 = seed;
        s53.append(bcs::to_bytes(&53u64));
        assert!(ds[0] == aptos_std::from_bcs::to_u256(sha3_256(s0)), 0);
        assert!(ds[53] == aptos_std::from_bcs::to_u256(sha3_256(s53)), 1);
        assert!(ds[54] == 1, 2);
        assert!(ds.length() == pq_vss::opening_elements(), 3);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    #[expected_failure(abort_code = 0x1000e, location = ace::pq_vss)]
    fun test_dual_requires_positional_ack(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        let session = setup_dual(&framework, &ws);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        pq_vss::on_share_holder_ack(&ws[0], session);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    #[expected_failure(abort_code = 0x30008, location = ace::pq_vss)]
    fun test_dual_double_ack_rejected(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        let session = setup_dual(&framework, &ws);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        pq_vss::on_share_holder_ack_at(&ws[2], session, 2);
        pq_vss::on_share_holder_ack_at(&ws[2], session, 4); // c's second position: fine
        pq_vss::on_share_holder_ack_at(&ws[2], session, 2);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    #[expected_failure(abort_code = 0x50007, location = ace::pq_vss)]
    fun test_dual_ack_for_foreign_position_rejected(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        let session = setup_dual(&framework, &ws);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        pq_vss::on_share_holder_ack_at(&ws[2], session, 5); // position 5 is d's
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    #[expected_failure(abort_code = 0x10002, location = ace::pq_vss)]
    /// Overlap across segments is fine; a duplicate inside one segment is not.
    fun test_dual_rejects_duplicate_within_segment(framework: signer, a: signer, b: signer, c: signer, d: signer, e: signer) {
        pq_share_key::setup_for_testing();
        register_keys(&vector[a, b, c, d, e]);
        pq_vss::new_dual_session(&framework, @0xd0, vector[@0xa1, @0xa2, @0xa3, @0xa4], vector[@0xa2, @0xa3, @0xa4, @0xa5, @0xa2]);
    }

    // ── Cancellation ─────────────────────────────────────────────────────────

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6, g = @0xa7, h = @0xa8, i = @0xa9)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_vss)]
    /// A cancelled session accepts no z upload (and so no reveal).
    fun test_cancelled_session_rejects_z_upload(
        framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer, g: signer, h: signer, i: signer,
    ) {
        pq_share_key::setup_for_testing();
        let ws = vector[a, b, c, d, e, f, g, h, i];
        let session = setup_dual(&framework, &ws);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        ack_positions(session, &ws, vector[0, 1, 2, 3, 4, 5, 6, 7, 8]);
        pq_vss::cancel(&framework, session);
        assert!(pq_vss::cancelled(session) && pq_vss::state_code(session) == pq_vss::state_cancelled(), 0);
        assert!(!pq_vss::completed(session) && !pq_vss::failed(session), 1);
        pq_vss::pass_ack_window_for_testing();
        pq_vss::upload_z_for_testing(&dealer, session, 0, vector[pq_rq::zero()]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_vss)]
    /// Cancelled before the dealer committed: the commit is rejected.
    fun test_cancelled_session_rejects_commit(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        pq_vss::cancel(&framework, session);
        pq_vss::deal_dummy_for_testing(&dealer, session);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_vss)]
    /// Cancelling in the ACK phase blocks ACKs; cancel is idempotent.
    fun test_cancelled_session_rejects_acks(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        pq_vss::cancel(&framework, session);
        pq_vss::cancel(&framework, session);
        pq_vss::on_share_holder_ack(&hs[0], session);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_vss)]
    /// Cancelling mid-reveal blocks the remaining reveal chunks.
    fun test_cancelled_session_rejects_reveal(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        pq_vss::deal_dummy_for_testing(&dealer, session);
        pq_vss::on_share_holder_ack(&hs[0], session);
        pq_vss::on_share_holder_ack(&hs[1], session);
        pq_vss::on_share_holder_ack(&hs[2], session);
        pq_vss::pass_ack_window_for_testing();
        pq_vss::upload_dummy_z_for_testing(&dealer, session);
        pq_vss::reveal_for_testing(&dealer, session, 3, 0, sha3_256(b"salt"), vector[pq_rq::zero()]);
        pq_vss::cancel(&framework, session);
        pq_vss::reveal_for_testing(&dealer, session, 3, 1, vector[], vector[pq_rq::zero()]);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// Cancel leaves a finished session alone.
    fun test_cancel_is_noop_after_success(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        pq_vss::deal_and_ack_for_testing(&dealer, session, &hs);
        pq_vss::cancel(&framework, session);
        assert!(pq_vss::completed(session) && !pq_vss::cancelled(session), 0);
    }

    #[test(framework = @0x1, dealer = @0xd0, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x5000f, location = ace::pq_vss)]
    fun test_cancel_requires_creator(framework: signer, dealer: signer, a: signer, b: signer, c: signer, d: signer) {
        pq_share_key::setup_for_testing();
        let hs = vector[a, b, c, d];
        let session = setup(&framework, &hs);
        pq_vss::cancel(&dealer, session);
    }
}
