// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// A proposal passes with n - f votes of the current committee of n (f = floor((n-1)/3)), and
/// epoch 0 gets the BLS threshold floor(n/2) + 1.
module ace::network_quorum_tests {
    use std::option::none;
    use std::vector::range;
    use ace::network;
    use ace::network_test_utils::{addrs, proposal_bytes, start, state};
    use ace::voting;

    #[test]
    fun test_derived_values() {
        // (n, n - f, floor(n/2) + 1)
        let cases = vector[
            vector[1, 1, 1], vector[2, 2, 2], vector[3, 3, 2], vector[4, 3, 3], vector[5, 4, 3],
            vector[7, 5, 4], vector[10, 7, 6], vector[20, 14, 11], vector[21, 15, 11],
        ];
        cases.for_each_ref(|c| {
            let c: &vector<u64> = c;
            let (quorum, bls) = network::derived_for_testing(c[0]);
            assert!(quorum == c[1] && bls == c[2], c[0]);
        });
    }

    /// Epoch 0 with `n` workers has BLS threshold `bls`. A proposal (`new_proposal_v1`, by the
    /// admin or by node 0, whose proposal is its vote) gets a voting session with threshold
    /// `quorum`: `quorum - 1` votes do not start an epoch change, `quorum` votes do.
    fun assert_quorum(framework: &signer, ace: &signer, n: u64, by_node: bool, quorum: u64, bls: u64) {
        let ws = start(framework, ace, n, n);
        let (_, size, threshold, _) = state();
        assert!(size == n && threshold == bls, 1);

        let (proposer, slot) = if (by_node) (&ws[0], 0) else (ace, n);
        network::new_proposal_v1_for_testing(proposer, proposal_bytes(addrs(&ws, n), none(), 0));
        let (session, proposal_threshold) = network::proposal_for_testing(slot);
        let (_, voting_threshold) = voting::session_votes_and_threshold(session);
        assert!(voting_threshold == quorum && proposal_threshold == bls, 2);

        let first = if (by_node) 1 else 0; // node 0 already voted by proposing
        range(first, quorum - 1).for_each(|i| voting::vote(&ws[i], session));
        network::touch_for_testing();
        let (_, _, _, running) = state();
        assert!(running == @0x0 && !voting::completed(session), 3);

        voting::vote(&ws[quorum - 1], session);
        network::touch_for_testing();
        let (_, _, _, running) = state();
        assert!(running != @0x0 && voting::completed(session), 4);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    fun test_quorum_n4(framework: signer, ace: signer) {
        assert_quorum(&framework, &ace, 4, false, 3, 3);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    fun test_quorum_n5(framework: signer, ace: signer) {
        assert_quorum(&framework, &ace, 5, true, 4, 3);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    fun test_quorum_n7(framework: signer, ace: signer) {
        assert_quorum(&framework, &ace, 7, false, 5, 4);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    /// With n = 3, f = 0: every node must vote.
    fun test_quorum_n3(framework: signer, ace: signer) {
        assert_quorum(&framework, &ace, 3, true, 3, 2);
    }
}
