// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Private notes: every Aptos account gets its own encryption key from the ACE post-quantum
/// PRF, and only that account can get it.
///
/// The app has no state. The label of a user's key is `LABEL_PREFIX ‖ user address` (49 bytes),
/// so every user has their own label and their own output. A request for a label is served only
/// if its proof shows that whoever asks controls the account in the label:
///
/// - `proof` = Ed25519 public key (32 bytes) ‖ signature (64 bytes);
/// - the public key is the account's current key: its authentication key is
///   `SHA3-256(public key ‖ 0x00)` (a single-signer Ed25519 account);
/// - the signature is over `proof_message(label, response_enc_key)`, which covers the request's
///   response key. A node sees every proof it serves; because the signature covers the response
///   key, a node cannot reuse it to have the other nodes answer to a key of its own.
///
/// The output depends only on the label, not on the key, so a user who rotates their account key
/// keeps the same notes key.
module app::private_notes {
    use std::bcs;
    use std::option::{Self, Option};
    use aptos_framework::account;
    use aptos_std::ed25519;
    use aptos_std::from_bcs;

    /// Every label starts with this.
    const LABEL_PREFIX: vector<u8> = b"private-notes/v1/";
    /// Domain separation for what users sign: a signature for this app cannot be taken for one
    /// on anything else.
    const PROOF_DOMAIN: vector<u8> = b"ACE-EXAMPLE-PRIVATE-NOTES-v1";
    const PUBLIC_KEY_LENGTH: u64 = 32;
    const SIGNATURE_LENGTH: u64 = 64;

    /// The label of `user`'s notes key.
    public fun label_of(user: address): vector<u8> {
        let label = LABEL_PREFIX;
        label.append(bcs::to_bytes(&user));
        label
    }

    /// What a user signs to ask for their key:
    /// `BCS(PROOF_DOMAIN) ‖ app address ‖ BCS(label) ‖ response_enc_key`.
    public fun proof_message(label: vector<u8>, response_enc_key: vector<u8>): vector<u8> {
        let message = bcs::to_bytes(&PROOF_DOMAIN);
        message.append(bcs::to_bytes(&@app));
        message.append(bcs::to_bytes(&label));
        message.append(response_enc_key);
        message
    }

    #[view]
    /// The ACE hook. `true` iff `label` is a user's label and `proof` is a signature by that
    /// user's current Ed25519 key over `proof_message(label, response_enc_key)`. Never aborts.
    public fun on_ace_prf_request(label: vector<u8>, response_enc_key: vector<u8>, proof: vector<u8>): bool {
        let user = user_of(&label);
        if (user.is_none() || proof.length() != PUBLIC_KEY_LENGTH + SIGNATURE_LENGTH) return false;
        let user = user.destroy_some();
        let public_key = ed25519::new_unvalidated_public_key_from_bytes(proof.slice(0, PUBLIC_KEY_LENGTH));
        if (!controls(user, &public_key)) return false;
        let signature = ed25519::new_signature_from_bytes(proof.slice(PUBLIC_KEY_LENGTH, proof.length()));
        ed25519::signature_verify_strict(&signature, &public_key, proof_message(label, response_enc_key))
    }

    /// The user a label names, if it is a well-formed label.
    fun user_of(label: &vector<u8>): Option<address> {
        let prefix_length = LABEL_PREFIX.length();
        if (label.length() != prefix_length + 32 || label.slice(0, prefix_length) != LABEL_PREFIX) {
            return option::none()
        };
        option::some(from_bcs::to_address(label.slice(prefix_length, label.length())))
    }

    /// Whether `public_key` is the current key of the single-signer Ed25519 account `user`.
    fun controls(user: address, public_key: &ed25519::UnvalidatedPublicKey): bool {
        account::exists_at(user)
            && account::get_authentication_key(user) == ed25519::unvalidated_public_key_to_authentication_key(public_key)
    }
}
