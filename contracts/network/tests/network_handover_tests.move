// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// Handing over to another version at DONE, and what the old version still allows.
module ace::network_handover_tests {
    use std::option::some;
    use std::signer::address_of;
    use std::string::utf8;
    use ace::handoff;
    use ace::network;
    use ace::network_test_utils::{addrs, complete_attempt, endpoints, propose, request, running_attempt, spec_bcs, start};
    use ace::pq_share_key;
    use ace::secret_usage;
    use ace::voting;
    use ace::worker_config;
    use ace_core::core;

    /// Genesis, epoch 1 with a secret, then a code-only switch to @0xb (same committee, the
    /// secret retained). Returns (epoch change of epoch 1, epoch change of epoch 2).
    fun switch_to_b(framework: &signer, ws: &vector<signer>): (address, address) {
        start(framework, ws, 60);
        let nodes = addrs(ws);
        propose(ws, 0, spec_bcs(@ace, nodes, 60, vector[], vector[request()]), 3);
        network::touch();
        let ec1 = running_attempt();
        complete_attempt(ws);
        let (_, _, secrets, _, _, _) = network::state_for_testing();
        let kid = secret_usage::secret_keypair_id(&secrets[0]);
        propose(ws, 3, spec_bcs(@0xb, nodes, 90, vector[kid], vector[]), 3);
        network::touch();
        let ec2 = running_attempt();
        complete_attempt(ws);
        (ec1, ec2)
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// At DONE the version starts the new epoch, writes its handoff and points the core at the
    /// spec's version. The handoff carries the committee with endpoints and epoch keys, the
    /// secrets, both epoch changes and the epoch timing; the old version's views stay readable.
    fun test_hand_over_at_done(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        let (ec1, ec2) = switch_to_b(&framework, &ws);
        assert!(core::current() == @0xb && network::successor_for_testing() == @0xb, 0);
        let (epoch, nodes, secrets, ec, previous, running) = network::state_for_testing();
        assert!(epoch == 2 && ec == ec2 && previous == ec1 && running == @0x0, 1);
        let (h_epoch, _, h_duration, h_nodes, h_endpoints, h_ec, h_keys, h_previous, h_secrets) =
            handoff::unpack(handoff::from_bcs(core::handoff()));
        assert!(h_epoch == 2 && h_duration == 90_000_000 && h_nodes == nodes && h_endpoints == endpoints(4), 2);
        assert!(h_ec == ec2 && h_previous == ec1 && h_secrets == secrets, 3);
        assert!(h_keys[2] == some(pq_share_key::get_key(address_of(&ws[2]), ec2)), 4);
        network::state_view_bcs();
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30001, location = ace::live)]
    fun test_touch_aborts_after_hand_over(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        switch_to_b(&framework, &vector[a, b, c, d]);
        network::touch();
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30001, location = ace::live)]
    fun test_propose_aborts_after_hand_over(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        switch_to_b(&framework, &ws);
        network::new_proposal(&ws[0], spec_bcs(@ace, addrs(&ws), 60, vector[], vector[]), utf8(b""), 2);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30001, location = ace::live)]
    fun test_endpoint_aborts_after_hand_over(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        switch_to_b(&framework, &ws);
        worker_config::register_endpoint(&ws[0], utf8(b"http://x"));
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30001, location = ace::live)]
    fun test_key_registration_aborts_after_hand_over(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        switch_to_b(&framework, &ws);
        pq_share_key::register(&ws[0], @0xec9, pq_share_key::test_xwing_ek_bytes(9));
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30001, location = ace::live)]
    /// A proposal still pending in the old version cannot collect votes.
    fun test_vote_aborts_after_hand_over(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        switch_to_b(&framework, &ws);
        let session = voting::new_session(&ws[0], addrs(&ws), 3);
        voting::vote(&ws[1], session);
    }
}
