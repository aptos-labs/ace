// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module app::private_notes_tests {
    use std::bcs;
    use std::signer;
    use aptos_framework::account;
    use aptos_std::ed25519;
    use app::private_notes::{label_of, on_ace_prf_request, proof_message};

    /// Stand-ins for two response keys (the node passes `BCS(pke::EncryptionKey)`, 1219 bytes).
    const RESPONSE_KEY: vector<u8> = x"02c009aa";
    const OTHER_RESPONSE_KEY: vector<u8> = x"02c009bb";

    struct User has drop {
        addr: address,
        sk: ed25519::SecretKey,
        pk: vector<u8>,
    }

    /// A single-signer Ed25519 account, created at the address its key derives.
    fun new_user(): User {
        let (sk, pk) = ed25519::generate_keys();
        let pk = ed25519::validated_public_key_to_bytes(&pk);
        let account = account::create_account_from_ed25519_public_key(pk);
        User { addr: signer::address_of(&account), sk, pk }
    }

    /// `pk ‖ signature` over `message`.
    fun sign(user: &User, message: vector<u8>): vector<u8> {
        let proof = user.pk;
        proof.append(ed25519::signature_to_bytes(&ed25519::sign_arbitrary_bytes(&user.sk, message)));
        proof
    }

    fun prove(user: &User, label: vector<u8>, response_enc_key: vector<u8>): vector<u8> {
        sign(user, proof_message(label, response_enc_key))
    }

    #[test]
    fun the_label_is_the_prefix_and_the_user_address() {
        let label = label_of(@0x42);
        let expected = b"private-notes/v1/";
        expected.append(bcs::to_bytes(&@0x42));
        assert!(label == expected, 0);
        assert!(label.length() == 49, 1);
    }

    #[test]
    fun a_users_own_proof_for_their_label_is_accepted() {
        let alice = new_user();
        let label = label_of(alice.addr);
        assert!(on_ace_prf_request(label, RESPONSE_KEY, prove(&alice, label, RESPONSE_KEY)), 0);
    }

    #[test]
    fun a_proof_replayed_with_another_response_key_is_refused() {
        let alice = new_user();
        let label = label_of(alice.addr);
        assert!(!on_ace_prf_request(label, OTHER_RESPONSE_KEY, prove(&alice, label, RESPONSE_KEY)), 0);
    }

    #[test]
    fun another_users_proof_for_a_label_is_refused() {
        let alice = new_user();
        let bob = new_user();
        let label = label_of(alice.addr);
        assert!(!on_ace_prf_request(label, RESPONSE_KEY, prove(&bob, label, RESPONSE_KEY)), 0);
    }

    #[test]
    fun a_key_that_does_not_control_the_account_is_refused() {
        let alice = new_user();
        let (sk, pk) = ed25519::generate_keys();
        let stranger = User { addr: alice.addr, sk, pk: ed25519::validated_public_key_to_bytes(&pk) };
        let label = label_of(alice.addr);
        assert!(!on_ace_prf_request(label, RESPONSE_KEY, prove(&stranger, label, RESPONSE_KEY)), 0);
    }

    #[test]
    fun an_address_without_an_account_is_refused() {
        let alice = new_user();
        let label = label_of(@0xdead);
        assert!(!on_ace_prf_request(label, RESPONSE_KEY, prove(&alice, label, RESPONSE_KEY)), 0);
    }

    #[test]
    fun a_proof_for_another_app_is_refused() {
        let alice = new_user();
        let label = label_of(alice.addr);
        let message = bcs::to_bytes(&b"ACE-EXAMPLE-PRIVATE-NOTES-v1");
        message.append(bcs::to_bytes(&@0xbeef));
        message.append(bcs::to_bytes(&label));
        message.append(RESPONSE_KEY);
        assert!(!on_ace_prf_request(label, RESPONSE_KEY, sign(&alice, message)), 0);
    }

    #[test]
    fun malformed_labels_are_refused() {
        let alice = new_user();
        let wrong_prefix = b"private-notes/v2/";
        wrong_prefix.append(bcs::to_bytes(&alice.addr));
        let too_long = label_of(alice.addr);
        too_long.push_back(0);
        let too_short = label_of(alice.addr);
        too_short.pop_back();
        let labels = vector[wrong_prefix, too_long, too_short, b"", bcs::to_bytes(&alice.addr)];
        labels.for_each(|label| {
            assert!(!on_ace_prf_request(label, RESPONSE_KEY, prove(&alice, label, RESPONSE_KEY)), 0);
        });
    }

    #[test]
    fun malformed_proofs_are_refused() {
        let alice = new_user();
        let label = label_of(alice.addr);
        let valid = prove(&alice, label, RESPONSE_KEY);
        let too_long = valid;
        too_long.push_back(0);
        let proofs = vector[b"", alice.pk, valid.slice(0, 95), too_long, valid.slice(32, 96), x"00"];
        proofs.for_each(|proof| assert!(!on_ace_prf_request(label, RESPONSE_KEY, proof), 0));
    }
}
