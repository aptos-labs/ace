// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// The content of a proposal: what the next epoch should be (docs/auditor/protocols.md §10.2).
///
/// Encoded as a BCS enum: ULEB128 variant index, then the variant's fields. This version accepts
/// variant 0 (`V1`) only and rejects any other index and trailing bytes. A later version may
/// add variants; a proposal that moves this version to another is parsed and executed here, so
/// it can only use this version's variants.
///
/// There are no threshold inputs: the vote quorum is n - f of the current committee and the
/// secrets' threshold f + 1 of their committee, f = floor((n-1)/3).
module ace::epoch_spec {
    use std::error;
    use aptos_std::bcs_stream::{Self, BCSStream};
    use ace::secret_usage::{Self, SecretRequest};

    /// Unknown variant, malformed field, or bytes after the spec.
    const E_MALFORMED_SPEC: u64 = 1;

    const VARIANT_V1: u64 = 0;

    enum EpochSpec has copy, drop, store {
        V1 {
            /// The version that runs the network from the next epoch on: this version's address
            /// to stay, another one to hand over to it at DONE.
            version: address,
            nodes: vector<address>,
            epoch_duration_secs: u64,
            /// Keypair ids of current secrets to keep; each is reshared to `nodes`.
            secrets_to_retain: vector<address>,
            /// Secrets to create (one DKG each).
            new_secrets: vector<SecretRequest>,
        }
    }

    /// Parses an `EpochSpec`. Aborts on an unknown variant, a malformed field (including an
    /// invalid secret request) or trailing bytes.
    public fun from_bcs(bytes: vector<u8>): EpochSpec {
        let stream = bcs_stream::new(bytes);
        assert!(bcs_stream::deserialize_uleb128(&mut stream) == VARIANT_V1, error::invalid_argument(E_MALFORMED_SPEC));
        let parsed = EpochSpec::V1 {
            version: bcs_stream::deserialize_address(&mut stream),
            nodes: bcs_stream::deserialize_vector(&mut stream, |s| bcs_stream::deserialize_address(s)),
            epoch_duration_secs: bcs_stream::deserialize_u64(&mut stream),
            secrets_to_retain: bcs_stream::deserialize_vector(&mut stream, |s| bcs_stream::deserialize_address(s)),
            new_secrets: bcs_stream::deserialize_vector(&mut stream, |s| deserialize_request(s)),
        };
        assert!(!bcs_stream::has_remaining(&mut stream), error::invalid_argument(E_MALFORMED_SPEC));
        parsed
    }

    fun deserialize_request(stream: &mut BCSStream): SecretRequest {
        let expected_usage = bcs_stream::deserialize_u64(stream);
        secret_usage::new_request(expected_usage, bcs_stream::deserialize_string(stream))
    }

    public fun version(self: &EpochSpec): address {
        self.version
    }

    public fun nodes(self: &EpochSpec): vector<address> {
        self.nodes
    }

    public fun epoch_duration_secs(self: &EpochSpec): u64 {
        self.epoch_duration_secs
    }

    public fun secrets_to_retain(self: &EpochSpec): vector<address> {
        self.secrets_to_retain
    }

    public fun new_secrets(self: &EpochSpec): vector<SecretRequest> {
        self.new_secrets
    }

    #[test_only]
    public fun new_v1_for_testing(
        version: address,
        nodes: vector<address>,
        epoch_duration_secs: u64,
        secrets_to_retain: vector<address>,
        new_secrets: vector<SecretRequest>,
    ): EpochSpec {
        EpochSpec::V1 { version, nodes, epoch_duration_secs, secrets_to_retain, new_secrets }
    }
}
