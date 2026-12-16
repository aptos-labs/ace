// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// The BLS threshold is derived from the committee size, floor(n/2) + 1: at epoch 0, at every
/// epoch change (proposed or scheduled), in `new_proposal_v1` bytes (which have no threshold),
/// and the entry points that take a threshold accept only that value.
module ace::network_threshold_tests {
    use std::option::{none, some};
    use std::vector::range;
    use aptos_framework::timestamp;
    use ace::epoch_change;
    use ace::network;
    use ace::network_test_utils::{addrs, epoch_secs, proposal_bytes, start, state, workers};
    use ace::voting;

    /// The admin proposes `nodes` (v1 bytes) and the first n - f nodes vote; returns the
    /// running epoch change after `touch`.
    fun pass_proposal(ace: &signer, ws: &vector<signer>, nodes: vector<address>, epoch: u64): address {
        network::new_proposal_v1_for_testing(ace, proposal_bytes(nodes, none(), epoch));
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
    /// Proposed and scheduled epoch changes use floor(n'/2) + 1, also when the current threshold
    /// is not the derived one (a BLS DKR reshares from the old threshold to it).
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

        // Scheduled, on a network whose threshold is not the derived one.
        network::set_cur_threshold_for_testing(6);
        timestamp::fast_forward_seconds(epoch_secs());
        network::touch_for_testing();
        let (_, _, _, ec) = state();
        let (nxt_nodes, nxt_threshold) = epoch_change::nxt_nodes_and_threshold(ec);
        assert!(nxt_nodes == addrs(&ws, 7) && nxt_threshold == 4, 4);
        finish(ec);
        let (epoch, _, threshold, _) = state();
        assert!(epoch == 2 && threshold == 4, 5);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    /// `new_proposal_v1` bytes have no threshold; the stored proposal gets the derived one.
    fun test_new_proposal_v1_derives_threshold(framework: signer, ace: signer) {
        let ws = start(&framework, &ace, 5, 4);
        network::new_proposal_v1_for_testing(&ace, proposal_bytes(addrs(&ws, 5), none(), 0));
        let (_, threshold) = network::proposal_for_testing(4);
        assert!(threshold == 3, 1);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    #[expected_failure(abort_code = 0x1000d, location = ace::network)]
    /// Bytes left after the v1 fields abort (E_PROPOSAL_DESERIALIZATION_FAILED).
    fun test_new_proposal_v1_rejects_trailing_bytes(framework: signer, ace: signer) {
        let ws = start(&framework, &ace, 4, 4);
        let bytes = proposal_bytes(addrs(&ws, 4), none(), 0);
        bytes.push_back(0);
        network::new_proposal_v1_for_testing(&ace, bytes);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    /// `new_proposal` (bytes with `threshold`) accepts the derived threshold.
    fun test_new_proposal_accepts_derived_threshold(framework: signer, ace: signer) {
        let ws = start(&framework, &ace, 5, 4);
        network::new_proposal_for_testing(&ws[0], proposal_bytes(addrs(&ws, 5), some(3), 0));
        let (session, threshold) = network::proposal_for_testing(0);
        let (_, quorum) = voting::session_votes_and_threshold(session);
        assert!(threshold == 3 && quorum == 3, 1);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    #[expected_failure(abort_code = 0x10018, location = ace::network)]
    /// `new_proposal` rejects any other threshold, even one with t >= 2, 2t > n, t <= n (4 of 5).
    fun test_new_proposal_rejects_other_threshold(framework: signer, ace: signer) {
        let ws = start(&framework, &ace, 5, 4);
        network::new_proposal_for_testing(&ws[0], proposal_bytes(addrs(&ws, 5), some(4), 0));
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    /// `start_initial_epoch` accepts the derived threshold.
    fun test_start_initial_epoch_accepts_derived_threshold(framework: signer, ace: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let ws = workers(5);
        network::start_initial_epoch_for_testing(&ace, addrs(&ws, 5), 3, epoch_secs());
        let (epoch, n, threshold, _) = state();
        assert!(epoch == 0 && n == 5 && threshold == 3, 1);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    #[expected_failure(abort_code = 0x10018, location = ace::network)]
    /// `start_initial_epoch` rejects any other threshold, even one with t >= 2, 2t > n, t <= n (4 of 5).
    fun test_start_initial_epoch_rejects_other_threshold(framework: signer, ace: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let ws = workers(5);
        network::start_initial_epoch_for_testing(&ace, addrs(&ws, 5), 4, epoch_secs());
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    #[expected_failure(abort_code = 0x1000e, location = ace::network)]
    /// A one-node committee cannot hold BLS secrets (floor(1/2) + 1 = 1 < 2).
    fun test_start_initial_epoch_v1_rejects_one_node(framework: signer, ace: signer) {
        start(&framework, &ace, 1, 1);
    }
}
