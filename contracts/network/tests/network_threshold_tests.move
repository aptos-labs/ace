// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// The BLS threshold is derived from the committee size, floor(n/2) + 1: at epoch 0, at every
/// epoch change (proposed or scheduled), and for proposals, whose bytes carry no threshold.
module ace::network_threshold_tests {
    use std::vector::range;
    use aptos_framework::timestamp;
    use ace::epoch_change;
    use ace::network;
    use ace::network_test_utils::{addrs, epoch_secs, proposal_bytes, start, state};
    use ace::voting;

    /// The admin proposes `nodes` and the first n - f nodes vote; returns the running epoch
    /// change after `touch`.
    fun pass_proposal(ace: &signer, ws: &vector<signer>, nodes: vector<address>, epoch: u64): address {
        network::new_proposal_for_testing(ace, proposal_bytes(nodes, epoch));
        let (_, n, _, _) = state();
        let (session, _) = network::proposal_for_testing(n);
        let (quorum, _) = network::derived_for_testing(n);
        range(0, quorum).for_each(|i| voting::vote(&ws[i], session));
        network::touch_for_testing();
        let (_, _, _, running) = state();
        running
    }

    /// Drives a BLS-only epoch change without secrets to DONE and applies it.
    fun finish(ec: address) {
        range(0, 3).for_each(|_| epoch_change::touch_for_testing(ec));
        assert!(epoch_change::completed(ec), 100);
        network::touch_for_testing();
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    /// Proposed and scheduled epoch changes use floor(n'/2) + 1 of the next committee.
    fun test_epoch_changes_derive_bls_threshold(framework: signer, ace: signer) {
        let ws = start(&framework, &ace, 7, 4);
        let (_, _, threshold, _) = state();
        assert!(threshold == 3, 1);

        // Proposed: 4 -> 7 nodes.
        let ec = pass_proposal(&ace, &ws, addrs(&ws, 7), 0);
        let (nxt_nodes, nxt_threshold) = epoch_change::nxt_nodes_and_threshold(ec);
        assert!(nxt_nodes.length() == 7 && nxt_threshold == 4, 2);
        finish(ec);
        let (epoch, n, threshold, running) = state();
        assert!(epoch == 1 && n == 7 && threshold == 4 && running == @0x0, 3);

        // Scheduled: same 7 nodes.
        timestamp::fast_forward_seconds(epoch_secs());
        network::touch_for_testing();
        let (_, _, _, ec) = state();
        let (nxt_nodes, nxt_threshold) = epoch_change::nxt_nodes_and_threshold(ec);
        assert!(nxt_nodes == addrs(&ws, 7) && nxt_threshold == 4, 4);
        finish(ec);
        let (epoch, _, threshold, _) = state();
        assert!(epoch == 2 && threshold == 4, 5);

        // Proposed: 7 -> 5 nodes.
        let ec = pass_proposal(&ace, &ws, addrs(&ws, 5), 2);
        let (_, nxt_threshold) = epoch_change::nxt_nodes_and_threshold(ec);
        assert!(nxt_threshold == 3, 6);
        finish(ec);
        let (epoch, n, threshold, _) = state();
        assert!(epoch == 3 && n == 5 && threshold == 3, 7);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    /// Proposal bytes have no threshold; the stored proposal gets the derived one.
    fun test_new_proposal_derives_threshold(framework: signer, ace: signer) {
        let ws = start(&framework, &ace, 5, 4);
        network::new_proposal_for_testing(&ace, proposal_bytes(addrs(&ws, 5), 0));
        let (_, threshold) = network::proposal_for_testing(4);
        assert!(threshold == 3, 1);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    #[expected_failure(abort_code = 0x1000d, location = ace::network)]
    /// Bytes left after the last field abort (E_PROPOSAL_DESERIALIZATION_FAILED).
    fun test_new_proposal_rejects_trailing_bytes(framework: signer, ace: signer) {
        let ws = start(&framework, &ace, 4, 4);
        let bytes = proposal_bytes(addrs(&ws, 4), 0);
        bytes.push_back(0);
        network::new_proposal_for_testing(&ace, bytes);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    #[expected_failure(abort_code = 0x1000e, location = ace::network)]
    /// A one-node committee cannot hold BLS secrets (floor(1/2) + 1 = 1 < 2).
    fun test_start_initial_epoch_rejects_one_node(framework: signer, ace: signer) {
        start(&framework, &ace, 1, 1);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    #[expected_failure(abort_code = 0x1000e, location = ace::network)]
    /// A proposal for a one-node committee aborts (E_INVALID_SECRET_SHARING_PARAMETERS).
    fun test_new_proposal_rejects_one_node(framework: signer, ace: signer) {
        let ws = start(&framework, &ace, 4, 4);
        network::new_proposal_for_testing(&ace, proposal_bytes(addrs(&ws, 1), 0));
    }
}
