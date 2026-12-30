// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// `network::activate`: the genesis handoff, activating once, and what is refused before.
module ace::network_activation_tests {
    use std::option::{Self, none, some};
    use std::string::utf8;
    use std::vector::range;
    use aptos_framework::account::create_signer_for_test;
    use aptos_framework::timestamp;
    use ace::handoff;
    use ace::network;
    use ace::network_test_utils::{addrs, endpoints, genesis_handoff, publish, start};
    use ace::pke;
    use ace::secret_usage;
    use ace_core::core;

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// Genesis: epoch 0 with the handoff's committee and endpoints, no keys, no epoch change,
    /// no secret.
    fun test_genesis(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        start(&framework, &ws, 60);
        let (epoch, nodes, secrets, ec, previous, running) = network::state_for_testing();
        assert!(epoch == 0 && nodes == addrs(&ws) && secrets.is_empty(), 0);
        assert!(ec == @0x0 && previous == @0x0 && running == @0x0, 1);
        let (endpoint, key) = network::registration_for_testing(2);
        assert!(endpoint == endpoints(4)[2] && key.is_none(), 2);
        assert!(network::is_active() && network::deployer() == @deployer, 3);
        network::state_view_bcs();
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// A handoff from a predecessor: the epoch's endpoints and keys are taken as given (a node
    /// may have neither); an epoch start in the future is clamped to now.
    fun test_handoff_with_secrets(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let nodes = addrs(&vector[a, b, c, d]);
        let key = pke::enc_key_from_bytes(pke::test_xwing_ek_bytes(5));
        let secret = secret_usage::new_secret(@0x5e, @0x5f, 16, utf8(b""));
        let endpoints = endpoints(4);
        endpoints[1] = none();
        publish(handoff::to_bcs(&handoff::new_v1(
            3, timestamp::now_microseconds() + 1, 60_000_000, nodes, endpoints, @0xec3,
            vector[some(key), none(), some(key), some(key)], @0xec2, vector[secret],
        )));
        network::activate();
        let (epoch, _, secrets, ec, previous, _) = network::state_for_testing();
        assert!(epoch == 3 && secrets == vector[secret] && ec == @0xec3 && previous == @0xec2, 0);
        let (e0, k0) = network::registration_for_testing(0);
        let (e1, k1) = network::registration_for_testing(1);
        assert!(e0 == some(utf8(b"http://n0")) && k0 == some(key) && e1.is_none() && k1.is_none(), 1);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x80010, location = ace::network)]
    /// The handoff is read once.
    fun test_activate_once(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        start(&framework, &vector[a, b, c, d], 60);
        network::activate();
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30001, location = ace::network)]
    /// Before activation the version runs nothing (here `touch`).
    fun test_touch_before_activation_aborts(framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        publish(genesis_handoff(vector[@0xa1, @0xa2, @0xa3, @0xa4], 60));
        network::touch();
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x3000a, location = ace::network)]
    /// A version the core does not point at cannot be activated.
    fun test_activate_requires_current(framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        core::initialize(&create_signer_for_test(@ace_core), @0xb, genesis_handoff(vector[@0xa1, @0xa2, @0xa3, @0xa4], 60));
        network::init_for_testing();
        network::activate();
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x30001, location = ace::network)]
    /// The state view needs an active version.
    fun test_view_before_activation_aborts(framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        publish(b"");
        network::state_view_bcs();
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10008, location = ace::network)]
    /// A genesis committee needs 4..20 nodes.
    fun test_genesis_committee_too_small(framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        publish(genesis_handoff(vector[@0xa1, @0xa2, @0xa3], 60));
        network::activate();
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x1000e, location = ace::network)]
    /// Every node needs an endpoint slot (and a key slot) in the handoff.
    fun test_handoff_lengths_must_match(framework: signer) {
        timestamp::set_time_has_started_for_testing(&framework);
        let nodes = vector[@0xa1, @0xa2, @0xa3, @0xa4];
        let keys = range(0, 4).map(|_| option::none());
        publish(handoff::to_bcs(&handoff::new_v1(0, 0, 60_000_000, nodes, endpoints(3), @0x0, keys, @0x0, vector[])));
        network::activate();
    }
}
