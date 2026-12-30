// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::epoch_spec_tests {
    use std::bcs;
    use std::string::utf8;
    use ace::epoch_spec;
    use ace::secret_usage;

    fun sample(): epoch_spec::EpochSpec {
        epoch_spec::new_v1_for_testing(
            @0xb, vector[@0xa1, @0xa2, @0xa3, @0xa4], 3600, vector[@0x5e],
            vector[secret_usage::new_request(16, utf8(b"note"))],
        )
    }

    #[test]
    /// The BCS of `V1` starts with variant index 0, then the fields; it parses back.
    fun test_round_trip() {
        let sb = sample();
        let bytes = bcs::to_bytes(&sb);
        assert!(bytes[0] == 0, 0);
        let parsed = epoch_spec::from_bcs(bytes);
        assert!(parsed == sb, 1);
        assert!(parsed.version() == @0xb && parsed.nodes() == vector[@0xa1, @0xa2, @0xa3, @0xa4], 2);
        assert!(parsed.epoch_duration_secs() == 3600 && parsed.secrets_to_retain() == vector[@0x5e], 3);
        assert!(parsed.new_secrets().length() == 1, 4);
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::epoch_spec)]
    /// A variant this version does not know is rejected.
    fun test_unknown_variant_rejected() {
        let bytes = bcs::to_bytes(&sample());
        bytes[0] = 1;
        epoch_spec::from_bcs(bytes);
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::epoch_spec)]
    fun test_trailing_bytes_rejected() {
        let bytes = bcs::to_bytes(&sample());
        bytes.push_back(0);
        epoch_spec::from_bcs(bytes);
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::secret_usage)]
    /// Secret requests are validated while parsing: usage 1 is not supported.
    fun test_unsupported_usage_rejected() {
        let sb = epoch_spec::new_v1_for_testing(@0xb, vector[], 60, vector[], vector[]);
        let bytes = bcs::to_bytes(&sb);
        bytes.pop_back(); // empty new_secrets
        bytes.append(vector[1, 1, 0, 0, 0, 0, 0, 0, 0, 0]); // one request: usage 1, empty note
        epoch_spec::from_bcs(bytes);
    }
}
