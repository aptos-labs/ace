// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Registry for ACE threshold-secret usages.
///
/// Primitive id `i` corresponds to bit `1 << i` in a secret usage mask. The
/// group scheme remains an implementation detail derived from that mask.
module ace::secret_usage {
    use std::error;
    use std::string::{Self, String};
    use ace::group;

    const E_UNSUPPORTED_USAGE: u64 = 1;
    const E_INCONSISTENT_GROUP_SCHEME: u64 = 2;
    const E_NOTE_TOO_LONG: u64 = 3;

    /// Internal sentinel for "no usage bit seen yet" while merging. Never returned.
    const NO_GROUP_SCHEME: u8 = 255;
    /// Pseudo group scheme for secrets that live in no elliptic-curve group (post-quantum
    /// secrets, e.g. the Pilvi dPRF over R_q). Returned by `usage_group_scheme`; never a valid
    /// `ace::group` scheme, so it cannot be mixed with group-based usages on one secret.
    const GROUP_SCHEME__NONE: u8 = 254;

    const PRIMITIVE__BFIBE_BLS12381_SHORTPK_OTP_HMAC: u8 = 0;
    const PRIMITIVE__BFIBE_BLS12381_SHORTSIG_AEAD: u8 = 1;
    const PRIMITIVE__BLS12381_THRESHOLD_VRF: u8 = 2;
    // Streaming + seekable sibling of shortsig-aead. Same G2 IBE half; only the client-side
    // DEM/API differs. A distinct primitive/usage lets on-chain policy authorize "encrypt stream"
    // separately from "encrypt block".
    const PRIMITIVE__BFIBE_BLS12381_SHORTSIG_AEADSTREAM: u8 = 3;
    // Post-quantum threshold PRF: Pilvi distributed weak PRF over R_q (ePrint 2025/1691 Fig. 7),
    // DKG/DKR via ace::pq_dkg / ace::pq_dkr. See docs/proposals/pq-threshold-prf.md.
    // The suffix names the parameter set: lattice dimension 49 x 256 = 12544, log2 q ~ 318. A future
    // parameter set gets a new name.
    const PRIMITIVE__PILVI_DPRF_12544_Q318: u8 = 4;

    const USAGE__BFIBE_BLS12381_SHORTPK_OTP_HMAC: u64 = 1;
    const USAGE__BFIBE_BLS12381_SHORTSIG_AEAD: u64 = 2;
    const USAGE__BLS12381_THRESHOLD_VRF: u64 = 4;
    const USAGE__BFIBE_BLS12381_SHORTSIG_AEADSTREAM: u64 = 8;
    const USAGE__PILVI_DPRF_12544_Q318: u64 = 16;

    const SUPPORTED_USAGE_MASK: u64 = 31;
    const MAX_NOTE_BYTES: u64 = 256;

    struct SecretRequest has copy, drop, store {
        expected_usage: u64,
        note: String,
    }

    #[view]
    public fun primitive_bfibe_bls12381_shortpk_otp_hmac(): u8 {
        PRIMITIVE__BFIBE_BLS12381_SHORTPK_OTP_HMAC
    }

    #[view]
    public fun primitive_bfibe_bls12381_shortsig_aead(): u8 {
        PRIMITIVE__BFIBE_BLS12381_SHORTSIG_AEAD
    }

    #[view]
    public fun primitive_bls12381_threshold_vrf(): u8 {
        PRIMITIVE__BLS12381_THRESHOLD_VRF
    }

    #[view]
    public fun primitive_bfibe_bls12381_shortsig_aeadstream(): u8 {
        PRIMITIVE__BFIBE_BLS12381_SHORTSIG_AEADSTREAM
    }

    #[view]
    public fun primitive_pilvi_dprf_12544_q318(): u8 {
        PRIMITIVE__PILVI_DPRF_12544_Q318
    }

    #[view]
    public fun usage_bfibe_bls12381_shortpk_otp_hmac(): u64 {
        USAGE__BFIBE_BLS12381_SHORTPK_OTP_HMAC
    }

    #[view]
    public fun usage_bfibe_bls12381_shortsig_aead(): u64 {
        USAGE__BFIBE_BLS12381_SHORTSIG_AEAD
    }

    #[view]
    public fun usage_bls12381_threshold_vrf(): u64 {
        USAGE__BLS12381_THRESHOLD_VRF
    }

    #[view]
    public fun usage_bfibe_bls12381_shortsig_aeadstream(): u64 {
        USAGE__BFIBE_BLS12381_SHORTSIG_AEADSTREAM
    }

    #[view]
    public fun usage_pilvi_dprf_12544_q318(): u64 {
        USAGE__PILVI_DPRF_12544_Q318
    }

    #[view]
    /// The pseudo group scheme id of post-quantum (group-less) secrets.
    public fun group_scheme_none(): u8 {
        GROUP_SCHEME__NONE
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
        if (primitive == PRIMITIVE__BFIBE_BLS12381_SHORTPK_OTP_HMAC) {
            USAGE__BFIBE_BLS12381_SHORTPK_OTP_HMAC
        } else if (primitive == PRIMITIVE__BFIBE_BLS12381_SHORTSIG_AEAD) {
            USAGE__BFIBE_BLS12381_SHORTSIG_AEAD
        } else if (primitive == PRIMITIVE__BLS12381_THRESHOLD_VRF) {
            USAGE__BLS12381_THRESHOLD_VRF
        } else if (primitive == PRIMITIVE__BFIBE_BLS12381_SHORTSIG_AEADSTREAM) {
            USAGE__BFIBE_BLS12381_SHORTSIG_AEADSTREAM
        } else if (primitive == PRIMITIVE__PILVI_DPRF_12544_Q318) {
            USAGE__PILVI_DPRF_12544_Q318
        } else {
            abort error::invalid_argument(E_UNSUPPORTED_USAGE)
        }
    }

    #[view]
    public fun primitive_group_scheme(primitive: u8): u8 {
        usage_group_scheme(usage_for_primitive(primitive))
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

    public fun validate_request(request: &SecretRequest): u8 {
        validate_metadata(request.expected_usage, &request.note)
    }

    public fun validate_metadata(expected_usage: u64, note: &String): u8 {
        let scheme = usage_group_scheme(expected_usage);
        assert!(string::length(note) <= MAX_NOTE_BYTES, error::invalid_argument(E_NOTE_TOO_LONG));
        scheme
    }

    public fun usage_supported(expected_usage: u64): bool {
        expected_usage != 0 && (expected_usage | SUPPORTED_USAGE_MASK) == SUPPORTED_USAGE_MASK
    }

    public fun usage_group_scheme(expected_usage: u64): u8 {
        assert!(usage_supported(expected_usage), error::invalid_argument(E_UNSUPPORTED_USAGE));

        let scheme = NO_GROUP_SCHEME;
        if (has_usage(expected_usage, USAGE__BFIBE_BLS12381_SHORTPK_OTP_HMAC)) {
            scheme = merge_group_scheme(scheme, group::scheme_bls12381_g1());
        };
        if (has_usage(expected_usage, USAGE__BFIBE_BLS12381_SHORTSIG_AEAD)) {
            scheme = merge_group_scheme(scheme, group::scheme_bls12381_g2());
        };
        if (has_usage(expected_usage, USAGE__BLS12381_THRESHOLD_VRF)) {
            scheme = merge_group_scheme(scheme, group::scheme_bls12381_g2());
        };
        if (has_usage(expected_usage, USAGE__BFIBE_BLS12381_SHORTSIG_AEADSTREAM)) {
            scheme = merge_group_scheme(scheme, group::scheme_bls12381_g2());
        };
        if (has_usage(expected_usage, USAGE__PILVI_DPRF_12544_Q318)) {
            scheme = merge_group_scheme(scheme, GROUP_SCHEME__NONE);
        };

        scheme
    }

    /// True iff `expected_usage` is a supported post-quantum (group-less) usage. Such secrets
    /// are generated by `ace::pq_dkg` and reshared by `ace::pq_dkr`, not by `dkg` / `dkr`.
    public fun usage_is_pq(expected_usage: u64): bool {
        usage_group_scheme(expected_usage) == GROUP_SCHEME__NONE
    }

    public fun request_is_pq(request: &SecretRequest): bool {
        usage_is_pq(request.expected_usage)
    }

    public fun request_group_scheme(request: &SecretRequest): u8 {
        usage_group_scheme(request.expected_usage)
    }

    fun has_usage(expected_usage: u64, usage: u64): bool {
        (expected_usage & usage) != 0
    }

    fun merge_group_scheme(current: u8, next: u8): u8 {
        if (current == NO_GROUP_SCHEME) {
            next
        } else {
            assert!(current == next, error::invalid_argument(E_INCONSISTENT_GROUP_SCHEME));
            current
        }
    }
}
