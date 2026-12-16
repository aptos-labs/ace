// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Secret usages and secret metadata.
///
/// Primitive id `i` corresponds to bit `1 << i` in a secret usage mask. This version supports one
/// primitive: the post-quantum threshold PRF (Pilvi distributed weak PRF over R_q, ePrint
/// 2025/1691 Fig. 7; DKG/DKR via `ace::pq_dkg` / `ace::pq_dkr`; docs/auditor/protocols.md §9).
/// The name carries the parameter set: lattice dimension 54 x 256 = 13824, log2 q ~ 318. A
/// future parameter set gets a new primitive id.
module ace::secret_usage {
    use std::error;
    use std::string::{Self, String};

    const E_UNSUPPORTED_USAGE: u64 = 1;
    const E_NOTE_TOO_LONG: u64 = 3;

    const PRIMITIVE__PILVI_DPRF_13824_Q318: u8 = 4;
    const USAGE__PILVI_DPRF_13824_Q318: u64 = 16;

    const SUPPORTED_USAGE_MASK: u64 = 16;
    const MAX_NOTE_BYTES: u64 = 256;

    /// A secret to create: its usage mask and a free-form note.
    struct SecretRequest has copy, drop, store {
        expected_usage: u64,
        note: String,
    }

    /// A secret as held in an epoch: its id (the `pq_dkg` session that created it), the session
    /// whose output its current holders store, and its usage and note. A resharing needs nothing
    /// else about the secret, so a secret handed over from another version reshares like any.
    struct Secret has copy, drop, store {
        keypair_id: address,
        session: address,
        expected_usage: u64,
        note: String,
    }

    #[view]
    public fun primitive_pilvi_dprf_13824_q318(): u8 {
        PRIMITIVE__PILVI_DPRF_13824_Q318
    }

    #[view]
    public fun usage_pilvi_dprf_13824_q318(): u64 {
        USAGE__PILVI_DPRF_13824_Q318
    }

    #[view]
    public fun supported_usage_mask(): u64 {
        SUPPORTED_USAGE_MASK
    }

    #[view]
    public fun max_note_bytes(): u64 {
        MAX_NOTE_BYTES
    }

    #[view]
    public fun usage_for_primitive(primitive: u8): u64 {
        assert!(primitive == PRIMITIVE__PILVI_DPRF_13824_Q318, error::invalid_argument(E_UNSUPPORTED_USAGE));
        USAGE__PILVI_DPRF_13824_Q318
    }

    public fun new_request(expected_usage: u64, note: String): SecretRequest {
        validate_metadata(expected_usage, &note);
        SecretRequest { expected_usage, note }
    }

    public fun request_expected_usage(request: &SecretRequest): u64 {
        request.expected_usage
    }

    public fun request_note(request: &SecretRequest): String {
        request.note
    }

    public fun validate_request(request: &SecretRequest) {
        validate_metadata(request.expected_usage, &request.note)
    }

    /// Aborts unless `expected_usage` is a non-empty subset of the supported usages and `note`
    /// is at most `MAX_NOTE_BYTES` long.
    public fun validate_metadata(expected_usage: u64, note: &String) {
        assert!(usage_supported(expected_usage), error::invalid_argument(E_UNSUPPORTED_USAGE));
        assert!(string::length(note) <= MAX_NOTE_BYTES, error::invalid_argument(E_NOTE_TOO_LONG));
    }

    public fun usage_supported(expected_usage: u64): bool {
        expected_usage != 0 && (expected_usage | SUPPORTED_USAGE_MASK) == SUPPORTED_USAGE_MASK
    }

    public fun new_secret(keypair_id: address, session: address, expected_usage: u64, note: String): Secret {
        validate_metadata(expected_usage, &note);
        Secret { keypair_id, session, expected_usage, note }
    }

    public fun secret_keypair_id(secret: &Secret): address {
        secret.keypair_id
    }

    public fun secret_session(secret: &Secret): address {
        secret.session
    }

    public fun secret_expected_usage(secret: &Secret): u64 {
        secret.expected_usage
    }

    public fun secret_note(secret: &Secret): String {
        secret.note
    }
}
