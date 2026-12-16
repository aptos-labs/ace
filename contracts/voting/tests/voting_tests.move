// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::voting_tests {
    use std::signer::address_of;
    use aptos_framework::account::create_signer_for_test;
    use ace::live;
    use ace::voting;
    use ace_core::core;

    #[test(owner = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3)]
    /// A session passes at `threshold` votes, on the next `touch`.
    fun test_passes_at_threshold(owner: signer, a: signer, b: signer, c: signer) {
        live::init_for_testing();
        let session = voting::new_session(&owner, vector[address_of(&a), address_of(&b), address_of(&c)], 2);
        voting::vote(&a, session);
        voting::touch(session);
        assert!(!voting::completed(session), 0);
        voting::vote(&c, session);
        voting::touch(session);
        assert!(voting::completed(session), 1);
        let (votes, threshold) = voting::session_votes_and_threshold(session);
        assert!(votes == vector[true, false, true] && threshold == 2, 2);
    }

    #[test(owner = @0xcafe, a = @0xa1)]
    #[expected_failure(abort_code = 0x30001, location = ace::live)]
    /// Once the core points at another version, `vote` aborts.
    fun test_vote_aborts_after_handover(owner: signer, a: signer) {
        live::init_for_testing();
        let session = voting::new_session(&owner, vector[address_of(&a)], 1);
        core::update(&create_signer_for_test(@ace), @0xb, vector[]);
        voting::vote(&a, session);
    }

    #[test(owner = @0xcafe, a = @0xa1, b = @0xa2)]
    #[expected_failure(abort_code = 0x50002, location = ace::voting)]
    fun test_non_voter_rejected(owner: signer, a: signer, b: signer) {
        live::init_for_testing();
        let session = voting::new_session(&owner, vector[address_of(&a)], 1);
        voting::vote(&b, session);
    }
}
