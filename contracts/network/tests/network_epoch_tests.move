// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// Epoch changes inside one version: DONE, FAILED and the scheduled resharing.
module ace::network_epoch_tests {
    use std::option::some;
    use std::signer::address_of;
    use std::string::utf8;
    use aptos_framework::timestamp;
    use ace::epoch_change;
    use ace::network;
    use ace::network_test_utils::{addrs, complete_attempt, keypair_ids, propose, request, running_attempt, spec_bcs, start};
    use ace::pke;
    use ace::secret_usage;
    use ace_core::core;

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// Epoch 1 creates a secret; epoch 2 reshares it to a committee that adds e, which needs
    /// nothing on chain beforehand (it registers with the attempt). Each DONE makes the attempt
    /// the current epoch change and the old one previous, and the epoch takes the committee's
    /// endpoints and keys from the attempt's registrations.
    fun test_create_then_reshare(framework: signer, a: signer, b: signer, c: signer, d: signer, e: signer) {
        let ws = vector[a, b, c, d];
        start(&framework, &ws, 60);
        propose(&ws, 0, spec_bcs(@ace, addrs(&ws), 60, vector[], vector[request()]), 3);
        network::touch();
        let ec1 = running_attempt();
        complete_attempt(&ws);
        let (epoch, _, secrets, ec, previous, running) = network::state_for_testing();
        assert!(epoch == 1 && secrets.length() == 1 && ec == ec1 && previous == @0x0 && running == @0x0, 0);
        let (endpoint, key) = network::registration_for_testing(1);
        assert!(endpoint == some(utf8(b"http://n1")) && key == some(pke::enc_key_from_bytes(pke::test_xwing_ek_bytes(1))), 1);

        ws.push_back(e);
        let kid = secret_usage::secret_keypair_id(&secrets[0]);
        propose(&ws, 1, spec_bcs(@ace, addrs(&ws), 60, vector[kid], vector[]), 3);
        network::touch();
        let ec2 = running_attempt();
        complete_attempt(&ws);
        let (epoch, nodes, secrets2, ec, previous, _) = network::state_for_testing();
        assert!(epoch == 2 && nodes == addrs(&ws) && ec == ec2 && previous == ec1, 3);
        let (endpoint, _) = network::registration_for_testing(4);
        assert!(endpoint == some(utf8(b"http://n4")), 2);
        assert!(keypair_ids(&secrets2) == vector[kid] && secret_usage::secret_session(&secrets2[0]) != kid, 4);
        assert!(core::current() == @ace, 5);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// A FAILED attempt rolls back: same epoch, the triggering proposal dropped, and, for a
    /// proposal that would hand over, the core keeps pointing at this version.
    fun test_failed_attempt_keeps_pointer(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        start(&framework, &ws, 3600);
        propose(&ws, 1, spec_bcs(@0xb, addrs(&ws), 60, vector[], vector[request()]), 3);
        network::touch();
        let ec = running_attempt();
        assert!(epoch_change::awaiting_keys(ec), 0);
        timestamp::fast_forward_seconds(600); // nobody registered a key: FAILED at the deadline
        network::touch();
        assert!(epoch_change::failed(ec) && epoch_change::failure_reason(ec) == 1, 1);
        let (epoch, _, secrets, current_ec, _, running) = network::state_for_testing();
        assert!(epoch == 0 && secrets.is_empty() && current_ec == @0x0 && running == @0x0, 2);
        let (_, present) = network::proposal_for_testing(1);
        assert!(!present && core::current() == @ace && network::successor_for_testing() == @0x0, 3);
        // Its proposer may propose again.
        network::new_proposal(&ws[1], spec_bcs(@ace, addrs(&ws), 60, vector[], vector[]), utf8(b""), 0);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// Without a passed proposal, an overdue epoch is reshared as is: same committee, every
    /// secret, same version and duration.
    fun test_scheduled_resharing(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        start(&framework, &ws, 60);
        propose(&ws, 0, spec_bcs(@ace, addrs(&ws), 120, vector[], vector[request()]), 3);
        network::touch();
        complete_attempt(&ws);
        let (_, _, secrets, _, _, _) = network::state_for_testing();
        network::touch();
        assert!(running_attempt() == @0x0, 0);
        timestamp::fast_forward_seconds(120);
        network::touch();
        let ec = running_attempt();
        assert!(ec != @0x0 && epoch_change::must_register(ec, address_of(&ws[3])), 1);
        complete_attempt(&ws);
        let (epoch, nodes, secrets2, current_ec, _, _) = network::state_for_testing();
        assert!(epoch == 2 && nodes == addrs(&ws) && current_ec == ec, 2);
        assert!(keypair_ids(&secrets2) == keypair_ids(&secrets) && core::current() == @ace, 3);
    }
}
