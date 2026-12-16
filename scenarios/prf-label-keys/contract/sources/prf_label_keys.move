// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Example app for the ACE post-quantum PRF (custom flow). The admin registers one Ed25519
/// public key per label; whoever holds a label's private key may derive the PRF output for that
/// label.
///
/// Every ACE node calls `on_ace_prf_request(label, response_enc_key, proof)` and serves the
/// request only on `true`. Here the proof is the label key's Ed25519 signature over
/// `BCS(label) ‖ response_enc_key`.
///
/// **The proof must bind `response_enc_key`.** Every node sees the proof of every request it
/// serves. If the hook accepted a proof with any response key, a node could replay it to the
/// other nodes with a response key of its own and learn the output. Because the signature covers
/// the response key, a replayed proof with another key is refused.
module admin::prf_label_keys {
    use std::bcs;
    use std::error;
    use std::signer;
    use aptos_std::ed25519;
    use aptos_std::table::{Self, Table};

    /// Only the admin may set label keys.
    const E_NOT_ADMIN: u64 = 1;
    /// The public key is not a valid Ed25519 public key.
    const E_INVALID_PUBLIC_KEY: u64 = 2;

    /// Length of an Ed25519 signature, the only proof length the hook accepts.
    const SIGNATURE_LENGTH: u64 = 64;

    struct LabelKeys has key {
        /// label → Ed25519 public key (32 bytes).
        keys: Table<vector<u8>, vector<u8>>,
    }

    fun init_module(admin: &signer) {
        move_to(admin, LabelKeys { keys: table::new() });
    }

    /// Allow derivations for `label` to the holder of the private key of `public_key`. Replaces
    /// the label's previous key.
    public entry fun set_label_key(admin: &signer, label: vector<u8>, public_key: vector<u8>) acquires LabelKeys {
        assert!(signer::address_of(admin) == @admin, error::permission_denied(E_NOT_ADMIN));
        assert!(
            ed25519::new_validated_public_key_from_bytes(public_key).is_some(),
            error::invalid_argument(E_INVALID_PUBLIC_KEY)
        );
        borrow_global_mut<LabelKeys>(@admin).keys.upsert(label, public_key);
    }

    /// The message a proof signs: `BCS(label) ‖ response_enc_key`.
    public fun proof_message(label: vector<u8>, response_enc_key: vector<u8>): vector<u8> {
        let message = bcs::to_bytes(&label);
        message.append(response_enc_key);
        message
    }

    #[view]
    /// The ACE hook: `true` iff `label` has a key and `proof` is that key's signature over
    /// `BCS(label) ‖ response_enc_key`.
    public fun on_ace_prf_request(label: vector<u8>, response_enc_key: vector<u8>, proof: vector<u8>): bool acquires LabelKeys {
        let keys = &borrow_global<LabelKeys>(@admin).keys;
        if (!keys.contains(label) || proof.length() != SIGNATURE_LENGTH) return false;
        let public_key = ed25519::new_unvalidated_public_key_from_bytes(*keys.borrow(label));
        let signature = ed25519::new_signature_from_bytes(proof);
        ed25519::signature_verify_strict(&signature, &public_key, proof_message(label, response_enc_key))
    }

    #[test_only]
    public fun init_for_test(admin: &signer) {
        init_module(admin);
    }
}
