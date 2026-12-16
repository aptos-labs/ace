// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module admin::prf_label_keys_tests {
    use aptos_std::ed25519;
    use admin::prf_label_keys::{Self, on_ace_prf_request};

    const LABEL: vector<u8> = b"label-1";
    /// Stand-ins for two response keys (the node passes `BCS(pke::EncryptionKey)`, 1219 bytes).
    const RESPONSE_KEY: vector<u8> = x"02c009aa";
    const OTHER_RESPONSE_KEY: vector<u8> = x"02c009bb";

    /// The app with `LABEL` registered to a fresh key; returns the key.
    fun setup(admin: &signer): ed25519::SecretKey {
        prf_label_keys::init_for_test(admin);
        let (sk, pk) = ed25519::generate_keys();
        prf_label_keys::set_label_key(admin, LABEL, ed25519::validated_public_key_to_bytes(&pk));
        sk
    }

    fun prove(sk: &ed25519::SecretKey, label: vector<u8>, response_enc_key: vector<u8>): vector<u8> {
        let message = prf_label_keys::proof_message(label, response_enc_key);
        ed25519::signature_to_bytes(&ed25519::sign_arbitrary_bytes(sk, message))
    }

    #[test(admin = @admin)]
    fun the_label_key_signature_over_label_and_response_key_is_accepted(admin: &signer) {
        let sk = setup(admin);
        assert!(on_ace_prf_request(LABEL, RESPONSE_KEY, prove(&sk, LABEL, RESPONSE_KEY)), 0);
    }

    #[test(admin = @admin)]
    fun a_proof_replayed_with_another_response_key_is_refused(admin: &signer) {
        let sk = setup(admin);
        assert!(!on_ace_prf_request(LABEL, OTHER_RESPONSE_KEY, prove(&sk, LABEL, RESPONSE_KEY)), 0);
    }

    #[test(admin = @admin)]
    fun a_wrong_proof_is_refused(admin: &signer) {
        setup(admin);
        let (other_sk, _) = ed25519::generate_keys();
        assert!(!on_ace_prf_request(LABEL, RESPONSE_KEY, prove(&other_sk, LABEL, RESPONSE_KEY)), 0);
        assert!(!on_ace_prf_request(LABEL, RESPONSE_KEY, x"00"), 1);
        assert!(!on_ace_prf_request(LABEL, RESPONSE_KEY, b""), 2);
    }

    #[test(admin = @admin)]
    fun a_label_without_a_key_is_refused(admin: &signer) {
        let sk = setup(admin);
        assert!(!on_ace_prf_request(b"label-2", RESPONSE_KEY, prove(&sk, b"label-2", RESPONSE_KEY)), 0);
    }

    #[test(admin = @admin)]
    fun a_new_key_replaces_the_old_one(admin: &signer) {
        let old = setup(admin);
        let (new, pk) = ed25519::generate_keys();
        prf_label_keys::set_label_key(admin, LABEL, ed25519::validated_public_key_to_bytes(&pk));
        assert!(!on_ace_prf_request(LABEL, RESPONSE_KEY, prove(&old, LABEL, RESPONSE_KEY)), 0);
        assert!(on_ace_prf_request(LABEL, RESPONSE_KEY, prove(&new, LABEL, RESPONSE_KEY)), 1);
    }

    #[test(admin = @admin, other = @0x123)]
    #[expected_failure(abort_code = 0x50001, location = admin::prf_label_keys)]
    fun only_the_admin_sets_label_keys(admin: &signer, other: &signer) {
        setup(admin);
        let (_, pk) = ed25519::generate_keys();
        prf_label_keys::set_label_key(other, LABEL, ed25519::validated_public_key_to_bytes(&pk));
    }

    #[test(admin = @admin)]
    #[expected_failure(abort_code = 0x10002, location = admin::prf_label_keys)]
    fun an_invalid_public_key_is_rejected(admin: &signer) {
        setup(admin);
        prf_label_keys::set_label_key(admin, LABEL, x"0102");
    }
}
