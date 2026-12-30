// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::pq_recon_tests {
    use std::bcs;
    use std::hash::sha3_256;
    use std::vector::range;
    use aptos_framework::account;
    use aptos_framework::timestamp;
    use aptos_std::from_bcs;
    use ace::pq_recon;
    use ace::pq_vss;

    fun worker_addr(i: u64): address {
        from_bcs::to_address(bcs::to_bytes(&((i as u256) + 0xa00)))
    }

    /// `n` holders w_0..w_{n-1}, and a session over two arbitrary source sessions.
    fun setup(framework: &signer, n: u64): (vector<signer>, address) {
        timestamp::set_time_has_started_for_testing(framework);
        let ws = range(0, n).map(|i| account::create_signer_for_test(worker_addr(i)));
        let holders = range(0, n).map(|i| worker_addr(i));
        let session = pq_recon::new_session(framework, holders, vector[@0x51, @0x52], pq_vss::test_holder_infos(n));
        (ws, session)
    }

    fun vote(ws: &vector<signer>, session: address, who: vector<u64>, h: vector<u8>) {
        who.for_each(|i| pq_recon::vote(&ws[i], session, h));
    }

    fun hash_a(): vector<u8> { sha3_256(b"x = A") }

    fun hash_b(): vector<u8> { sha3_256(b"x = B") }

    #[test(framework = @0x1)]
    /// n = 4 (f = 1): the second vote for the same hash completes the session.
    fun test_f_plus_one_equal_votes_complete(framework: signer) {
        let (ws, s) = setup(&framework, 4);
        vote(&ws, s, vector[2], hash_a());
        assert!(!pq_recon::completed(s) && !pq_recon::failed(s), 0);
        vote(&ws, s, vector[0], hash_a());
        assert!(pq_recon::completed(s), 1);
        assert!(pq_recon::result_hash(s) == hash_a(), 2);
    }

    #[test(framework = @0x1)]
    /// n = 7 (f = 2): three votes are needed, and f faulty holders voting for another hash do
    /// not prevent it.
    fun test_faulty_votes_do_not_block(framework: signer) {
        let (ws, s) = setup(&framework, 7);
        vote(&ws, s, vector[0, 1], hash_b());
        vote(&ws, s, vector[2, 3], hash_a());
        assert!(!pq_recon::completed(s), 0);
        vote(&ws, s, vector[4], hash_a());
        assert!(pq_recon::completed(s) && pq_recon::result_hash(s) == hash_a(), 1);
    }

    #[test(framework = @0x1)]
    /// Without f + 1 votes for one hash the session fails at the deadline, not before.
    fun test_split_votes_fail_at_deadline(framework: signer) {
        let (ws, s) = setup(&framework, 4);
        vote(&ws, s, vector[0], hash_a());
        vote(&ws, s, vector[1], hash_b());
        pq_recon::touch(s);
        assert!(!pq_recon::failed(s), 0);
        timestamp::update_global_time_for_test(pq_recon::deadline_for_testing(s) - 1);
        pq_recon::touch(s);
        assert!(!pq_recon::failed(s), 1);
        timestamp::update_global_time_for_test(pq_recon::deadline_for_testing(s));
        pq_recon::touch(s);
        assert!(pq_recon::failed(s) && !pq_recon::completed(s), 2);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30005, location = ace::pq_recon)]
    fun test_no_vote_at_the_deadline(framework: signer) {
        let (ws, s) = setup(&framework, 4);
        timestamp::update_global_time_for_test(pq_recon::deadline_for_testing(s));
        vote(&ws, s, vector[0], hash_a());
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30003, location = ace::pq_recon)]
    fun test_no_double_vote(framework: signer) {
        let (ws, s) = setup(&framework, 7);
        vote(&ws, s, vector[0], hash_a());
        vote(&ws, s, vector[0], hash_a());
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x50002, location = ace::pq_recon)]
    fun test_only_holders_vote(framework: signer) {
        let (_, s) = setup(&framework, 4);
        let outsider = account::create_signer_for_test(@0xbad);
        pq_recon::vote(&outsider, s, hash_a());
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10004, location = ace::pq_recon)]
    fun test_hash_must_be_32_bytes(framework: signer) {
        let (ws, s) = setup(&framework, 4);
        vote(&ws, s, vector[0], b"short");
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30001, location = ace::pq_recon)]
    /// A completed session takes no more votes.
    fun test_no_vote_after_completion(framework: signer) {
        let (ws, s) = setup(&framework, 4);
        vote(&ws, s, vector[0, 1], hash_a());
        vote(&ws, s, vector[2], hash_a());
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30008, location = ace::pq_recon)]
    fun test_result_hash_needs_completion(framework: signer) {
        let (_, s) = setup(&framework, 4);
        pq_recon::result_hash(s);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10006, location = ace::pq_recon)]
    fun test_one_info_per_holder(framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let holders = range(0, 4).map(|i| worker_addr(i));
        pq_recon::new_session(&framework, holders, vector[@0x51], pq_vss::test_holder_infos(3));
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10007, location = ace::pq_recon)]
    fun test_sources_required(framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let holders = range(0, 4).map(|i| worker_addr(i));
        pq_recon::new_session(&framework, holders, vector[], pq_vss::test_holder_infos(4));
    }
}
