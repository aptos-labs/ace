// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// Proposals: who may propose, what a spec may contain, and the n - f quorum.
module ace::network_proposal_tests {
    use std::bcs;
    use std::signer::address_of;
    use std::string::utf8;
    use std::vector::range;
    use aptos_framework::account::create_signer_for_test;
    use ace::network;
    use ace::network_test_utils::{addrs, propose, running_attempt, spec_bcs, start};
    use ace::voting;

    fun signers(n: u64): vector<signer> {
        range(0, n).map(|i| create_signer_for_test(aptos_std::from_bcs::to_address(bcs::to_bytes(&((i as u256) + 0xa00)))))
    }

    #[test]
    /// n - f with f = floor((n-1)/3).
    fun test_quorum_is_n_minus_f() {
        assert!(network::quorum_for_testing(4) == 3 && network::quorum_for_testing(5) == 4, 0);
        assert!(network::quorum_for_testing(7) == 5 && network::quorum_for_testing(10) == 7, 1);
        assert!(network::quorum_for_testing(20) == 14, 2);
    }

    #[test(framework = @0x1)]
    /// n = 7 (quorum 5): a proposal with 4 votes does not start an epoch change; the fifth vote
    /// passes it and the next touch starts it.
    fun test_proposal_passes_at_quorum(framework: signer) {
        let ws = signers(7);
        start(&framework, &ws, 60);
        let nodes = addrs(&ws);
        propose(&ws, 2, spec_bcs(@ace, nodes, 60, vector[], vector[]), 4);
        network::touch();
        assert!(running_attempt() == @0x0, 0);
        let (session, _) = network::proposal_for_testing(2);
        voting::vote(&ws[6], session);
        network::touch();
        assert!(running_attempt() != @0x0, 1);
    }

    #[test(framework = @0x1, outsider = @0xbad)]
    #[expected_failure(abort_code = 0x50002, location = ace::network)]
    fun test_only_current_nodes_propose(framework: signer, outsider: signer) {
        let ws = signers(4);
        start(&framework, &ws, 60);
        network::new_proposal(&outsider, spec_bcs(@ace, addrs(&ws), 60, vector[], vector[]), utf8(b""), 0);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10004, location = ace::network)]
    fun test_stale_target_epoch_rejected(framework: signer) {
        let ws = signers(4);
        start(&framework, &ws, 60);
        network::new_proposal(&ws[0], spec_bcs(@ace, addrs(&ws), 60, vector[], vector[]), utf8(b""), 1);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30006, location = ace::network)]
    fun test_one_proposal_per_node_and_epoch(framework: signer) {
        let ws = signers(4);
        start(&framework, &ws, 60);
        let sb = spec_bcs(@ace, addrs(&ws), 60, vector[], vector[]);
        network::new_proposal(&ws[0], sb, utf8(b""), 0);
        network::new_proposal(&ws[0], sb, utf8(b""), 0);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10007, location = ace::network)]
    fun test_version_zero_rejected(framework: signer) {
        let ws = signers(4);
        start(&framework, &ws, 60);
        network::new_proposal(&ws[0], spec_bcs(@0x0, addrs(&ws), 60, vector[], vector[]), utf8(b""), 0);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10009, location = ace::network)]
    fun test_duplicate_node_rejected(framework: signer) {
        let ws = signers(4);
        start(&framework, &ws, 60);
        let nodes = addrs(&ws);
        nodes[3] = nodes[0];
        network::new_proposal(&ws[0], spec_bcs(@ace, nodes, 60, vector[], vector[]), utf8(b""), 0);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x1000a, location = ace::network)]
    /// A new node must register its endpoint first.
    fun test_node_without_endpoint_rejected(framework: signer) {
        let ws = signers(5);
        let four = vector[];
        range(0, 4).for_each(|_| four.push_back(ws.remove(0)));
        start(&framework, &four, 60);
        let nodes = addrs(&four);
        nodes.push_back(address_of(&ws[0]));
        network::new_proposal(&four[0], spec_bcs(@ace, nodes, 60, vector[], vector[]), utf8(b""), 0);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x1000b, location = ace::network)]
    fun test_short_epoch_rejected(framework: signer) {
        let ws = signers(4);
        start(&framework, &ws, 60);
        network::new_proposal(&ws[0], spec_bcs(@ace, addrs(&ws), 29, vector[], vector[]), utf8(b""), 0);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x1000c, location = ace::network)]
    /// Secrets to retain are keypair ids of current secrets.
    fun test_unknown_secret_rejected(framework: signer) {
        let ws = signers(4);
        start(&framework, &ws, 60);
        network::new_proposal(&ws[0], spec_bcs(@ace, addrs(&ws), 60, vector[@0x5e], vector[]), utf8(b""), 0);
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10001, location = ace::epoch_spec)]
    /// The proposal bytes must be a spec this version knows.
    fun test_unknown_spec_variant_rejected(framework: signer) {
        let ws = signers(4);
        start(&framework, &ws, 60);
        let sb = spec_bcs(@ace, addrs(&ws), 60, vector[], vector[]);
        sb[0] = 1;
        network::new_proposal(&ws[0], sb, utf8(b""), 0);
    }
}
