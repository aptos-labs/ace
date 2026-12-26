// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::secret_usage_tests {
    use ace::secret_usage;
    use std::string;

    #[test]
    fun test_pilvi_dprf_13824_q318_usage() {
        assert!(secret_usage::primitive_pilvi_dprf_13824_q318() == 4, 0);
        assert!(secret_usage::usage_pilvi_dprf_13824_q318() == 16, 1);
        assert!(secret_usage::supported_usage_mask() == 16, 2);
        assert!(secret_usage::usage_for_primitive(4) == 16, 3);
        let request = secret_usage::new_request(16, string::utf8(b"pq"));
        secret_usage::validate_request(&request);
        assert!(secret_usage::request_expected_usage(&request) == 16, 4);
        assert!(secret_usage::request_note(&request) == string::utf8(b"pq"), 5);
    }

    #[test]
    fun test_secret_fields() {
        let s = secret_usage::new_secret(@0xa, @0xb, 16, string::utf8(b"n"));
        assert!(secret_usage::secret_keypair_id(&s) == @0xa && secret_usage::secret_session(&s) == @0xb, 0);
        assert!(secret_usage::secret_expected_usage(&s) == 16 && secret_usage::secret_note(&s) == string::utf8(b"n"), 1);
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::secret_usage)]
    fun test_rejects_empty_usage() {
        secret_usage::new_request(0, string::utf8(b""));
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::secret_usage)]
    /// Usage bits 0-3 are not supported by this version.
    fun test_rejects_other_usage_bits() {
        secret_usage::new_request(4, string::utf8(b""));
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::secret_usage)]
    fun test_rejects_unknown_bit() {
        secret_usage::new_request(16 | 32, string::utf8(b""));
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::secret_usage)]
    fun test_rejects_unknown_primitive() {
        secret_usage::usage_for_primitive(2);
    }

    #[test]
    #[expected_failure(abort_code = 0x10003, location = ace::secret_usage)]
    fun test_rejects_long_note() {
        let bytes = vector[];
        let i = 0;
        while (i <= secret_usage::max_note_bytes()) {
            bytes.push_back(0x61);
            i += 1;
        };
        secret_usage::new_request(16, string::utf8(bytes));
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::secret_usage)]
    fun test_secret_validates_usage() {
        secret_usage::new_secret(@0xa, @0xa, 2, string::utf8(b""));
    }
}
