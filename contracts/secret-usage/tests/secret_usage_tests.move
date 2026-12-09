// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::secret_usage_tests {
    use ace::group;
    use ace::secret_usage;
    use std::string;

    #[test]
    fun test_secret_usage_group_mapping() {
        assert!(
            secret_usage::usage_for_primitive(secret_usage::primitive_bfibe_bls12381_shortpk_otp_hmac())
                == secret_usage::usage_bfibe_bls12381_shortpk_otp_hmac(),
            0,
        );
        assert!(
            secret_usage::primitive_group_scheme(secret_usage::primitive_bfibe_bls12381_shortpk_otp_hmac())
                == group::scheme_bls12381_g1(),
            1,
        );
        assert!(
            secret_usage::usage_group_scheme(secret_usage::usage_bfibe_bls12381_shortpk_otp_hmac())
                == group::scheme_bls12381_g1(),
            2,
        );
        assert!(
            secret_usage::usage_group_scheme(secret_usage::usage_bfibe_bls12381_shortsig_aead())
                == group::scheme_bls12381_g2(),
            3,
        );
        assert!(
            secret_usage::usage_group_scheme(secret_usage::usage_bls12381_threshold_vrf())
                == group::scheme_bls12381_g2(),
            4,
        );
        assert!(
            secret_usage::usage_for_primitive(secret_usage::primitive_bfibe_bls12381_shortsig_aeadstream())
                == secret_usage::usage_bfibe_bls12381_shortsig_aeadstream(),
            5,
        );
        assert!(
            secret_usage::usage_group_scheme(secret_usage::usage_bfibe_bls12381_shortsig_aeadstream())
                == group::scheme_bls12381_g2(),
            6,
        );
    }

    #[test]
    fun test_secret_usage_allows_same_group_multi_usage() {
        let usage = secret_usage::usage_bfibe_bls12381_shortsig_aead()
            | secret_usage::usage_bls12381_threshold_vrf();
        assert!(secret_usage::usage_group_scheme(usage) == group::scheme_bls12381_g2(), 10);
    }

    #[test]
    fun test_secret_usage_allows_block_and_stream_on_one_keypair() {
        // Block (bit 2) and stream (bit 8) shortsig-aead share the G2 group, so one keypair may
        // carry both — reusing a single DKG for encrypt-block and encrypt-stream.
        let usage = secret_usage::usage_bfibe_bls12381_shortsig_aead()
            | secret_usage::usage_bfibe_bls12381_shortsig_aeadstream();
        assert!(secret_usage::usage_group_scheme(usage) == group::scheme_bls12381_g2(), 11);
    }

    #[test]
    #[expected_failure]
    fun test_secret_usage_rejects_empty_usage() {
        secret_usage::usage_group_scheme(0);
    }

    #[test]
    #[expected_failure]
    fun test_secret_usage_rejects_unsupported_usage() {
        // Bit 32 is above the supported mask (16 is now the Pilvi dPRF usage and is supported).
        secret_usage::usage_group_scheme(secret_usage::supported_usage_mask() | 32);
    }

    #[test]
    #[expected_failure]
    fun test_secret_usage_rejects_cross_group_multi_usage() {
        secret_usage::usage_group_scheme(
            secret_usage::usage_bfibe_bls12381_shortpk_otp_hmac()
                | secret_usage::usage_bfibe_bls12381_shortsig_aead(),
        );
    }

    #[test]
    fun test_pilvi_dprf_12544_q318_usage() {
        assert!(secret_usage::primitive_pilvi_dprf_12544_q318() == 4, 0);
        assert!(secret_usage::usage_pilvi_dprf_12544_q318() == 16, 1);
        assert!(secret_usage::supported_usage_mask() == 31, 2);
        assert!(
            secret_usage::usage_for_primitive(secret_usage::primitive_pilvi_dprf_12544_q318())
                == secret_usage::usage_pilvi_dprf_12544_q318(),
            3,
        );
        let none = secret_usage::group_scheme_none();
        assert!(!group::scheme_supported(none), 4);
        assert!(secret_usage::usage_group_scheme(secret_usage::usage_pilvi_dprf_12544_q318()) == none, 5);
        assert!(secret_usage::primitive_group_scheme(secret_usage::primitive_pilvi_dprf_12544_q318()) == none, 6);
        assert!(secret_usage::usage_is_pq(secret_usage::usage_pilvi_dprf_12544_q318()), 7);
        assert!(!secret_usage::usage_is_pq(secret_usage::usage_bls12381_threshold_vrf()), 8);
        let request = secret_usage::new_request(secret_usage::usage_pilvi_dprf_12544_q318(), string::utf8(b"pq"));
        assert!(secret_usage::request_is_pq(&request), 9);
        assert!(secret_usage::validate_request(&request) == none, 10);
    }

    #[test]
    #[expected_failure(abort_code = 0x10002, location = ace::secret_usage)]
    fun test_pilvi_dprf_12544_q318_cannot_share_keypair_with_bls() {
        secret_usage::usage_group_scheme(
            secret_usage::usage_pilvi_dprf_12544_q318() | secret_usage::usage_bls12381_threshold_vrf(),
        );
    }

    #[test]
    #[expected_failure]
    fun test_secret_usage_rejects_long_note() {
        let bytes = vector[];
        let i = 0;
        while (i <= secret_usage::max_note_bytes()) {
            bytes.push_back(0x61);
            i += 1;
        };
        secret_usage::new_request(
            secret_usage::usage_bls12381_threshold_vrf(),
            string::utf8(bytes),
        );
    }
}
