// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// What a version hands to its successor through `ace_core::core` (docs/auditor/protocols.md
/// §2.3): the state the successor needs but cannot read itself, because the predecessor's
/// objects have the predecessor's types. The genesis state of a network is a handoff too,
/// written by the operator at `core::initialize`.
///
/// Encoded as a BCS enum: ULEB128 variant index, then the variant's fields. Variant 0 (`V1`) is
/// the only one this version reads or writes. Proposals and sessions are not handed over.
module ace::handoff {
    use std::bcs;
    use std::error;
    use std::option::Option;
    use std::string::String;
    use aptos_std::bcs_stream::{Self, BCSStream};
    use ace::pke::{Self, EncryptionKey};
    use ace::secret_usage::{Self, Secret};

    /// Unknown variant, malformed field, or bytes after the handoff.
    const E_MALFORMED_HANDOFF: u64 = 1;

    const VARIANT_V1: u64 = 0;

    enum Handoff has copy, drop {
        V1 {
            epoch: u64,
            epoch_start_time_micros: u64,
            epoch_duration_micros: u64,
            /// The committee.
            nodes: vector<address>,
            /// endpoints[i]: the endpoint nodes[i] registered with `epoch_change` (at genesis:
            /// the operator's list), none if it did not register.
            endpoints: vector<Option<String>>,
            /// The epoch change that set up the epoch (`@0x0`: none, e.g. at genesis): the
            /// committee holds the secrets under it, and each node's key registered with it is
            /// the node's request-envelope key for the epoch.
            epoch_change: address,
            /// epoch_keys[i]: nodes[i]'s key registered with `epoch_change` (`pke` encoding,
            /// scheme-tagged), none if it has none.
            epoch_keys: vector<Option<EncryptionKey>>,
            /// `epoch_change` of the previous epoch (buffer window; `@0x0`: none).
            previous_epoch_change: address,
            /// The secrets the committee holds.
            secrets: vector<Secret>,
        }
    }

    public fun new_v1(
        epoch: u64,
        epoch_start_time_micros: u64,
        epoch_duration_micros: u64,
        nodes: vector<address>,
        endpoints: vector<Option<String>>,
        epoch_change: address,
        epoch_keys: vector<Option<EncryptionKey>>,
        previous_epoch_change: address,
        secrets: vector<Secret>,
    ): Handoff {
        Handoff::V1 {
            epoch, epoch_start_time_micros, epoch_duration_micros, nodes, endpoints, epoch_change,
            epoch_keys, previous_epoch_change, secrets,
        }
    }

    public fun to_bcs(handoff: &Handoff): vector<u8> {
        bcs::to_bytes(handoff)
    }

    /// Parses a `Handoff`. Aborts on an unknown variant, a malformed field (including invalid
    /// secret metadata) or trailing bytes.
    public fun from_bcs(bytes: vector<u8>): Handoff {
        let s = bcs_stream::new(bytes);
        assert!(bcs_stream::deserialize_uleb128(&mut s) == VARIANT_V1, error::invalid_argument(E_MALFORMED_HANDOFF));
        let handoff = Handoff::V1 {
            epoch: bcs_stream::deserialize_u64(&mut s),
            epoch_start_time_micros: bcs_stream::deserialize_u64(&mut s),
            epoch_duration_micros: bcs_stream::deserialize_u64(&mut s),
            nodes: bcs_stream::deserialize_vector(&mut s, |s| bcs_stream::deserialize_address(s)),
            endpoints: bcs_stream::deserialize_vector(&mut s, |s| {
                bcs_stream::deserialize_option(s, |s| bcs_stream::deserialize_string(s))
            }),
            epoch_change: bcs_stream::deserialize_address(&mut s),
            epoch_keys: bcs_stream::deserialize_vector(&mut s, |s| {
                bcs_stream::deserialize_option(s, |s| pke::deserialize_enc_key(s))
            }),
            previous_epoch_change: bcs_stream::deserialize_address(&mut s),
            secrets: bcs_stream::deserialize_vector(&mut s, |s| deserialize_secret(s)),
        };
        assert!(!bcs_stream::has_remaining(&mut s), error::invalid_argument(E_MALFORMED_HANDOFF));
        handoff
    }

    fun deserialize_secret(s: &mut BCSStream): Secret {
        let keypair_id = bcs_stream::deserialize_address(s);
        let session = bcs_stream::deserialize_address(s);
        let expected_usage = bcs_stream::deserialize_u64(s);
        secret_usage::new_secret(keypair_id, session, expected_usage, bcs_stream::deserialize_string(s))
    }

    /// (epoch, epoch_start_time_micros, epoch_duration_micros, nodes, endpoints, epoch_change,
    /// epoch_keys, previous_epoch_change, secrets).
    public fun unpack(handoff: Handoff): (
        u64, u64, u64, vector<address>, vector<Option<String>>, address, vector<Option<EncryptionKey>>, address, vector<Secret>,
    ) {
        let Handoff::V1 {
            epoch, epoch_start_time_micros, epoch_duration_micros, nodes, endpoints, epoch_change,
            epoch_keys, previous_epoch_change, secrets,
        } = handoff;
        (
            epoch, epoch_start_time_micros, epoch_duration_micros, nodes, endpoints, epoch_change,
            epoch_keys, previous_epoch_change, secrets,
        )
    }
}
