// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Input hashing H(x) → y ∈ R_q^54, sampled directly in the NTT domain (SPEC.md §2).

use crate::field::{sample_from_40_bytes, Fq, Limbs};
use crate::ring::{Poly, PHI, ZERO_POLY};
use crate::RANK;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

/// Domain separator of the input hash.
pub const H_DST: &[u8] = b"ACE-PQPRF-v1/H";

/// Bytes consumed per candidate element.
pub(crate) const CHUNK: usize = 40;

/// The hashed input y = H(x) ∈ R_q^54, held in the NTT domain.
///
/// Element (k, j) is the canonical integer `ŷ_k[j]` ∈ [0, q) of NTT slot j of the k-th ring
/// element, stored "raw" (not in Montgomery form; see `prf.rs`). `Y` is public: every worker and
/// the client can recompute it from x.
#[derive(Clone, PartialEq, Eq)]
pub struct Y(pub(crate) Vec<Poly>);

impl core::fmt::Debug for Y {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Y(rank {}, NTT domain)", self.0.len())
    }
}

impl Y {
    /// Canonical value of NTT slot `j` of ring element `k`, as 40 little-endian bytes.
    pub fn element_le_bytes(&self, k: usize, j: usize) -> [u8; 40] {
        limbs_to_le_bytes(&self.0[k][j].0)
    }
}

pub(crate) fn limbs_to_le_bytes(l: &Limbs) -> [u8; 40] {
    let mut out = [0u8; 40];
    for (i, x) in l.iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&x.to_le_bytes());
    }
    out
}

/// Rejection sampler of uniform canonical Z_q elements from a SHAKE256 stream (SPEC.md §2.3).
pub(crate) struct UniformSampler<R: XofReader> {
    reader: R,
    buf: [u8; CHUNK * 68], // 20 SHAKE256 blocks (rate 136)
    pos: usize,
}

impl UniformSampler<<Shake256 as ExtendableOutput>::Reader> {
    /// SHAKE256(dst ‖ msg).
    pub(crate) fn new(dst: &[u8], msg: &[u8]) -> Self {
        let mut h = Shake256::default();
        h.update(dst);
        h.update(msg);
        UniformSampler {
            reader: h.finalize_xof(),
            buf: [0u8; CHUNK * 68],
            pos: CHUNK * 68,
        }
    }
}

impl<R: XofReader> UniformSampler<R> {
    /// Next accepted canonical element.
    pub(crate) fn next(&mut self) -> Limbs {
        loop {
            if self.pos == self.buf.len() {
                self.reader.read(&mut self.buf);
                self.pos = 0;
            }
            let v = sample_from_40_bytes(&self.buf[self.pos..self.pos + CHUNK]);
            self.pos += CHUNK;
            if let Some(v) = v {
                return v;
            }
        }
    }

    /// Fill `RANK` polynomials, ring element k = 0..53 outer, NTT slot j = 0..255 inner.
    /// Values are stored raw (canonical).
    pub(crate) fn fill_raw(&mut self) -> Vec<Poly> {
        let mut out = vec![ZERO_POLY; RANK];
        for poly in out.iter_mut() {
            for x in poly.iter_mut() {
                *x = Fq(self.next());
            }
        }
        out
    }
}

/// y = H(x): SHAKE256("ACE-PQPRF-v1/H" ‖ x), rejection-sampled into 54·256 NTT-domain
/// coefficients (SPEC.md §2).
pub fn hash_input(x: &[u8]) -> Y {
    let y = UniformSampler::new(H_DST, x).fill_raw();
    debug_assert_eq!(y.len() * PHI, RANK * PHI);
    Y(y)
}
