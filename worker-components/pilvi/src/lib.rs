// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Pilvi distributed (weak) PRF (Cini–Lai–Woo, ePrint 2025/1691, Fig. 7) with the frozen
//! **ACE-PQPRF-v1** conventions. See `SPEC.md` in this crate for every interoperability
//! convention and `docs/auditor/protocols.md` §6 for the DKG and DKR protocols that use it.
//!
//! Parameters: `R_q = Z_q[X]/(X^256+1)`, module rank 54, log2 q = 318.24, p = 2^95, u = 2,
//! K = 32 evaluation points ζ_32^i = X^{16 i}, fixed ξ = 8, committees of n ≤ 20 with
//! f = ⌊(n−1)/3⌋ and t = f+1.
//!
//! Flow:
//! - worker: `y = hash_input(x)`, `c_i = par_eval(&share, &y)`, send `serialize_partial(i, &c_i)`;
//! - client: collect `(i, c_i)`, `v = robust_decode(&responses, n, t, f)?`,
//!   `key = derive_output(&v, x)`.
//!
//! Key management (SPEC.md §10, §11):
//! - DKG: each dealer runs [`vss::Dealing::single`]; recipients run [`vss::verify_plaintext`] and
//!   sum the verified contributions of the qualified dealers with [`aggregate`];
//! - DKR Option C: dealers run [`vss::Dealing::dual`]; old holders exchange their
//!   [`masked_opening`]s and run [`decode_masked_openings`] (in the node, as `pq_recon` players);
//!   new holders run [`assemble_new_share`] on the decoded value.

mod decode;
mod dkr;
mod field;
mod hash;
mod prf;
mod ring;
mod serialize;
mod sharing;
pub mod vss;

#[cfg(feature = "test-utils")]
mod dealer;
#[cfg(all(test, feature = "test-utils"))]
mod kat;
#[cfg(all(test, feature = "test-utils"))]
mod kat_vss;

pub use decode::{binom, robust_decode};
pub use dkr::{
    aggregate, assemble_new_share, decode_masked_openings, masked_opening, opening_digest,
    DecodedOpening, DualPolynomial, OpenedValue, DKR_DIGEST_DST, DKR_DUAL_DEAL_DST,
};
pub use hash::{hash_input, H_DST, Y};
pub use prf::{derive_output, par_eval, reconstruct, Partial, PrfValue, Share, KDF_DST};
pub use ring::{K, PHI};
pub use serialize::{
    deserialize_masked_opening, deserialize_partial, deserialize_share, serialize_masked_opening,
    serialize_partial, serialize_share, HEADER_LEN, KIND_MASKED_OPENING, KIND_PARTIAL, KIND_SHARE,
    MODULE_BODY_LEN, PARTIAL_BODY_LEN, PARTIAL_LEN, Q_BITS, SHARE_BODY_LEN, SHARE_LEN,
    WIRE_VERSION,
};

#[cfg(feature = "test-utils")]
pub use dealer::{deal, deal_from_seed, prf_direct, PrfKey, TEST_DEALER_DST};

/// Module rank n (number of R_q elements in a key, share or hashed input).
pub const RANK: usize = 54;
/// log2 p: partials live in R_p with p = 2^95.
pub const LOG_P: u32 = 95;
/// Final rounding modulus u (one output bit per coefficient).
pub const U: u32 = 2;
/// Fixed subtractive constant ξ (valid for every t ≤ 8 subset of the 32 points).
pub const XI: u64 = 8;
/// Maximum committee size (committee slots are 0..20).
pub const MAX_N: usize = 20;
/// Maximum threshold covered by the parameter set (t = 7 at n = 20).
pub const MAX_T: usize = 7;
/// The prime q in big-endian hex.
pub const Q_HEX: &str =
    "4b95623e69f937000000000000000000000000000000000000000000000000000000000000000001";

/// Byzantine fault bound f = ⌊(n−1)/3⌋ (SPEC.md §1).
pub const fn fault_bound(n: usize) -> usize {
    n.saturating_sub(1) / 3
}

/// Reconstruction threshold t = f + 1 (SPEC.md §1).
pub const fn threshold(n: usize) -> usize {
    fault_bound(n) + 1
}

/// The derived (n, t, f) of a PQ committee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Threshold {
    pub n: usize,
    pub t: usize,
    pub f: usize,
}

impl Threshold {
    /// f = ⌊(n−1)/3⌋, t = f+1, for 1 ≤ n ≤ 20.
    pub fn for_committee(n: usize) -> Result<Self, Error> {
        if n == 0 || n > MAX_N {
            return Err(Error::InvalidParameters("committee size must be in 1..=20"));
        }
        Ok(Threshold {
            n,
            t: threshold(n),
            f: fault_bound(n),
        })
    }
}

/// Errors returned by this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Parameters out of the supported range.
    InvalidParameters(&'static str),
    /// A committee slot index ≥ n (or ≥ 20).
    InvalidIndex(u8),
    /// The same committee slot appears twice.
    DuplicateIndex(u8),
    /// Fewer than t+f responses were supplied to robust decoding.
    NotEnoughResponses { got: usize, need: usize },
    /// No set of t+f responders has all t-subsets agreeing.
    NoConsistentSet,
    /// Unknown wire-format version.
    UnsupportedVersion(u8),
    /// Malformed encoding.
    Malformed(&'static str),
    /// `pq_vss`: the received z does not hash to the on-chain `z_hash` (SPEC.md §11).
    ZHashMismatch,
    /// `pq_vss`: the opening does not match its on-chain commitment c_p (SPEC.md §11).
    CommitmentMismatch,
    /// `pq_vss`: the opening violates the Π_LA relation e_54 + Σ d_m e_m = z(β) (SPEC.md §11).
    RelationMismatch,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidParameters(m) => write!(f, "invalid parameters: {m}"),
            Error::InvalidIndex(i) => write!(f, "invalid committee slot index {i}"),
            Error::DuplicateIndex(i) => write!(f, "duplicate committee slot index {i}"),
            Error::NotEnoughResponses { got, need } => {
                write!(f, "not enough responses: got {got}, need {need}")
            }
            Error::NoConsistentSet => {
                write!(f, "no consistent responder set (too many faulty responses)")
            }
            Error::UnsupportedVersion(v) => write!(f, "unsupported wire-format version {v}"),
            Error::Malformed(m) => write!(f, "malformed encoding: {m}"),
            Error::ZHashMismatch => write!(f, "pq_vss: z does not match z_hash"),
            Error::CommitmentMismatch => {
                write!(f, "pq_vss: opening does not match its commitment")
            }
            Error::RelationMismatch => write!(f, "pq_vss: opening violates the Π_LA relation"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_policy() {
        let cases = [
            (1, 1, 0),
            (3, 1, 0),
            (4, 2, 1),
            (7, 3, 2),
            (10, 4, 3),
            (16, 6, 5),
            (20, 7, 6),
        ];
        for (n, t, f) in cases {
            assert_eq!(Threshold::for_committee(n), Ok(Threshold { n, t, f }));
            assert!(n >= t + 2 * f);
        }
        assert!(Threshold::for_committee(0).is_err());
        assert!(Threshold::for_committee(21).is_err());
    }

    #[test]
    fn q_hex_matches_limbs() {
        let mut s = String::new();
        for l in field::Q.iter().rev() {
            s.push_str(&format!("{l:016x}"));
        }
        assert_eq!(s.trim_start_matches('0'), Q_HEX);
    }
}
