// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Rust mirror of `ace::secret_usage` for request-time policy checks.

/// Post-quantum threshold PRF (Pilvi dPRF, `secret_usage::USAGE__PILVI_DPRF_13824_Q318`).
pub const USAGE_PILVI_DPRF_13824_Q318: u64 = 16;

/// Whether a secret's on-chain usage mask allows the `required_usage` bit.
pub fn allows_usage(expected_usage: u64, required_usage: u64) -> bool {
    (expected_usage & required_usage) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_mask_checks_required_bit() {
        assert!(allows_usage(USAGE_PILVI_DPRF_13824_Q318, USAGE_PILVI_DPRF_13824_Q318));
        assert!(allows_usage(USAGE_PILVI_DPRF_13824_Q318 | 1, USAGE_PILVI_DPRF_13824_Q318));
        assert!(!allows_usage(4, USAGE_PILVI_DPRF_13824_Q318));
    }
}
