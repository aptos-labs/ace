// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Partial evaluation, reconstruction and the output KDF (SPEC.md §3, §4).
//!
//! Representation trick (from the prototype): shares are stored in NTT form, Montgomery
//! representation; y is stored raw (canonical integers in the limbs). A Montgomery product
//! (s·2^320)·y·2^−320 = s·y is therefore the canonical value of s·y, and the INTT (whose
//! twiddles are Montgomery) preserves this. After ParEval's INTT the limbs hold the canonical
//! integers of s_iᵀy in [0, q) with no conversions.

use crate::hash::Y;
use crate::ring::{ctx, Poly, K, PHI, ZERO_POLY};
use crate::{Error, LOG_P, MAX_N, MAX_T, XI};
use core::borrow::Borrow;
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Domain separator of the output KDF.
pub const KDF_DST: &[u8] = b"ACE-PQPRF-v1/KDF";

pub(crate) const MASK_P: u128 = (1u128 << LOG_P) - 1;

/// A worker's key share s_i = f(ζ_K^i) ∈ R_q^49, held in the NTT domain (Montgomery form).
/// Zeroized on drop.
#[derive(Clone)]
pub struct Share {
    pub(crate) idx: u8,
    pub(crate) s: Vec<Poly>,
}

impl Share {
    /// Committee slot i (0-based); the evaluation point is ζ_32^i = X^{16 i}.
    pub fn index(&self) -> u8 {
        self.idx
    }

    /// Constant-time equality (index and all coefficients).
    pub fn ct_eq(&self, other: &Share) -> bool {
        let mut acc = self.idx.ct_eq(&other.idx);
        for (a, b) in self.s.iter().zip(&other.s) {
            for (x, y) in a.iter().zip(b) {
                for (u, v) in x.0.iter().zip(&y.0) {
                    acc &= u.ct_eq(v);
                }
            }
        }
        bool::from(acc) && self.s.len() == other.s.len()
    }
}

impl Zeroize for Share {
    fn zeroize(&mut self) {
        for poly in self.s.iter_mut() {
            for x in poly.iter_mut() {
                x.zeroize();
            }
        }
        self.idx = 0;
    }
}
impl Drop for Share {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for Share {}

impl core::fmt::Debug for Share {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Share {{ idx: {}, s: <redacted> }}", self.idx)
    }
}

/// A partial evaluation c_i = ⌊s_iᵀ y⌉_p ∈ R_p: 256 coefficients in [0, 2^95).
/// Zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Partial {
    pub(crate) c: [u128; PHI],
}

impl Partial {
    /// Build from coefficients; fails if any coefficient is ≥ 2^95.
    pub fn from_coefficients(c: [u128; PHI]) -> Result<Self, Error> {
        if c.iter().any(|&x| x > MASK_P) {
            return Err(Error::Malformed("partial coefficient ≥ 2^95"));
        }
        Ok(Partial { c })
    }

    /// Coefficient j of c_i (in [0, 2^95)).
    pub fn coefficients(&self) -> &[u128; PHI] {
        &self.c
    }
}

impl Zeroize for Partial {
    fn zeroize(&mut self) {
        self.c.zeroize();
    }
}
impl Drop for Partial {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for Partial {}

impl core::fmt::Debug for Partial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Partial(<redacted>)")
    }
}

/// The 256-bit PRF value ⌊ξ·rᵀy⌉_2. Bit j (coefficient j) is bit (j mod 8) of byte j/8
/// (SPEC.md §3.4). Equality is constant-time. Zeroized on drop.
#[derive(Clone)]
pub struct PrfValue(pub(crate) [u8; 32]);

impl PrfValue {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        PrfValue(b)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub(crate) fn from_bits(bits: &[u8; PHI]) -> Self {
        let mut out = [0u8; 32];
        for (j, b) in bits.iter().enumerate() {
            out[j / 8] |= (b & 1) << (j % 8);
        }
        PrfValue(out)
    }
}
impl PartialEq for PrfValue {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}
impl Eq for PrfValue {}
impl Zeroize for PrfValue {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl Drop for PrfValue {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for PrfValue {}
impl core::fmt::Debug for PrfValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PrfValue(<redacted>)")
    }
}

/// Σ_k a_k ⊙ ŷ_k followed by the INTT. With `a` Montgomery and y raw, the result holds canonical
/// coefficients (module docs). The caller must zeroize the result if `a` is secret.
pub(crate) fn inner_product_coeff(a: &[Poly], y: &Y) -> Poly {
    let mut acc = ZERO_POLY;
    for (ak, yk) in a.iter().zip(&y.0) {
        for s in 0..PHI {
            acc[s] = acc[s].add(&ak[s].mul(&yk[s]));
        }
    }
    ctx().intt(&mut acc);
    acc
}

/// ParEval(s_i, y) = ⌊s_iᵀ y⌉_p with p = 2^95 (SPEC.md §3.1). Constant-time in the share.
pub fn par_eval(share: &Share, y: &Y) -> Partial {
    let c = ctx();
    let mut acc = inner_product_coeff(&share.s, y);
    let mut out = [0u128; PHI];
    for (o, a) in out.iter_mut().zip(acc.iter()) {
        *o = c.round_q_to_pow2(&a.0, LOG_P);
    }
    for a in acc.iter_mut() {
        a.zeroize();
    }
    Partial { c: out }
}

/// ⌊v⌉_2 for v ∈ Z_{2^95} (SPEC.md §3.2): ((v + 2^93) mod 2^95) >> 94, i.e. round half up with
/// wraparound.
#[inline]
pub(crate) fn round_p_to_bit(v: u128) -> u8 {
    ((((v + (1u128 << (LOG_P - 2))) & MASK_P) >> (LOG_P - 1)) & 1) as u8
}

/// D[d] = 2/(1 − ζ_32^d) ∈ Z[ζ_32] for 1 ≤ d < 32, in the basis ζ_32^m = X^{16m} (m < 16) with
/// ζ_32^16 = −1. Closed form: D[d] = Σ_{k=0}^{h−1} ζ_32^{dk} with h = 16 / 2^{v2(d)}, because
/// (1 − ζ^d)·Σ_{k<h} ζ^{dk} = 1 − ζ^{dh} = 1 − (−1) = 2. All coefficients are in {−1, 0, 1}.
pub(crate) fn d_table() -> &'static [[i8; 16]; K] {
    static T: std::sync::OnceLock<[[i8; 16]; K]> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let mut t = [[0i8; 16]; K];
        for (d, row) in t.iter_mut().enumerate().skip(1) {
            let h = 16 >> d.trailing_zeros();
            for k in 0..h {
                let e = (d * k) % K;
                if e < 16 {
                    row[e] += 1;
                } else {
                    row[e - 16] -= 1;
                }
            }
        }
        t
    })
}

/// Negacyclic product in Z[ζ_32] = Z[Y]/(Y^16 + 1), coefficients mod 2^128.
#[inline]
fn mul16(a: &[u128; 16], b: &[i8; 16]) -> [u128; 16] {
    let mut r = [0u128; 16];
    for (i, &ai) in a.iter().enumerate() {
        for (j, &bj) in b.iter().enumerate() {
            if bj == 0 {
                continue;
            }
            let p = ai.wrapping_mul(bj as i128 as u128);
            if i + j < 16 {
                r[i + j] = r[i + j].wrapping_add(p);
            } else {
                r[i + j - 16] = r[i + j - 16].wrapping_sub(p);
            }
        }
    }
    r
}

/// ξ·λ_i(T) as an integral element of Z[ζ_32] (coefficients of X^{16m}, m < 16), mod 2^95
/// (SPEC.md §3.3). λ_i(T) = Π_{k∈T, k≠i} 1/(1 − ζ_32^{i−k}) is the Lagrange coefficient at 0,
/// so ξλ_i = 8 · Π_{k≠i} D[(i − k) mod 32] / 2^{|T|−1}. The division is exact for |T| ≤ 8 and
/// any T ⊆ Z_32 (SPEC.md §3.3); it is done mod 2^128 and then shifted.
pub(crate) fn xi_lambda(i: u8, set: &[u8]) -> [u128; 16] {
    debug_assert!(set.len() <= MAX_T);
    let d = d_table();
    let mut acc = [0u128; 16];
    acc[0] = 1;
    let mut cnt = 0u32;
    for &k in set {
        if k != i {
            acc = mul16(&acc, &d[(i as usize + K - k as usize) % K]);
            cnt += 1;
        }
    }
    // × ξ / 2^cnt, ξ = 2^3
    const LOG_XI: u32 = XI.trailing_zeros();
    if cnt <= LOG_XI {
        for x in acc.iter_mut() {
            *x <<= LOG_XI - cnt;
        }
    } else {
        let sh = cnt - LOG_XI;
        for x in acc.iter_mut() {
            debug_assert_eq!(*x & ((1u128 << sh) - 1), 0, "ξλ_i not integral");
            *x >>= sh;
        }
    }
    for x in acc.iter_mut() {
        *x &= MASK_P;
    }
    acc
}

/// Σ_{i∈T} (ξλ_i)·c_i in R_p = Z_{2^95}[X]/(X^256+1), then ⌊·⌉_2. Indices must already be
/// validated (distinct, < MAX_N, |T| ≤ MAX_T).
pub(crate) fn rec_unchecked(parts: &[(u8, &Partial)]) -> PrfValue {
    let mut set = [0u8; MAX_T];
    for (s, (i, _)) in set.iter_mut().zip(parts) {
        *s = *i;
    }
    let set = &set[..parts.len()];
    let mut acc = [0u128; PHI];
    for (idx, p) in parts {
        let l = xi_lambda(*idx, set);
        for (m, &lm) in l.iter().enumerate() {
            if lm == 0 {
                continue;
            }
            let sh = 16 * m;
            // X^{sh}·c: index j → j + sh, wrapping with a sign flip.
            for j in 0..PHI - sh {
                acc[j + sh] = acc[j + sh].wrapping_add(lm.wrapping_mul(p.c[j]));
            }
            for j in PHI - sh..PHI {
                acc[j + sh - PHI] = acc[j + sh - PHI].wrapping_sub(lm.wrapping_mul(p.c[j]));
            }
        }
    }
    let mut bits = [0u8; PHI];
    for (b, a) in bits.iter_mut().zip(acc.iter()) {
        *b = round_p_to_bit(*a & MASK_P);
    }
    acc.zeroize();
    let v = PrfValue::from_bits(&bits);
    bits.zeroize();
    v
}

pub(crate) fn validate_indices(idx: impl Iterator<Item = u8>, n: usize) -> Result<(), Error> {
    let mut seen = 0u32;
    for i in idx {
        if i as usize >= n {
            return Err(Error::InvalidIndex(i));
        }
        if seen & (1 << i) != 0 {
            return Err(Error::DuplicateIndex(i));
        }
        seen |= 1 << i;
    }
    Ok(())
}

/// Rec(T, (c_i)_{i∈T}) = ⌊ Σ_{i∈T} ξλ_i(T)·c_i mod p ⌉_2 for one t-subset T (SPEC.md §3.3).
///
/// `parts` are (committee slot, partial) pairs; slots must be distinct and < 20, and
/// 1 ≤ |T| ≤ 7. This does **no** robustness checking: use [`crate::robust_decode`] on untrusted
/// responses.
pub fn reconstruct<P: Borrow<Partial>>(parts: &[(u8, P)]) -> Result<PrfValue, Error> {
    if parts.is_empty() || parts.len() > MAX_T {
        return Err(Error::InvalidParameters("reconstruct needs 1..=7 partials"));
    }
    validate_indices(parts.iter().map(|p| p.0), MAX_N)?;
    let refs: Vec<(u8, &Partial)> = parts.iter().map(|(i, p)| (*i, p.borrow())).collect();
    Ok(rec_unchecked(&refs))
}

/// out = SHA3-256("ACE-PQPRF-v1/KDF" ‖ prf_value ‖ x) (spec §2; SPEC.md §3.5).
pub fn derive_output(prf_value: &PrfValue, x: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(KDF_DST);
    h.update(prf_value.0);
    h.update(x);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d_table_matches_definition() {
        // (1 − ζ^d)·D[d] = 2 in Z[ζ_32].
        let t = d_table();
        for (d, row) in t.iter().enumerate().skip(1) {
            let mut one_minus = [0i8; 16];
            one_minus[0] = 1;
            let e = d % 32;
            if e < 16 {
                one_minus[e] -= 1;
            } else {
                one_minus[e - 16] += 1;
            }
            let a: [u128; 16] = core::array::from_fn(|m| row[m] as i128 as u128);
            let p = mul16(&a, &one_minus);
            let mut expect = [0u128; 16];
            expect[0] = 2;
            assert_eq!(p, expect, "d = {d}");
        }
    }

    #[test]
    fn round_p_to_bit_edges() {
        let q93 = 1u128 << 93;
        assert_eq!(round_p_to_bit(0), 0);
        assert_eq!(round_p_to_bit(q93 - 1), 0);
        assert_eq!(round_p_to_bit(q93), 1); // tie → up
        assert_eq!(round_p_to_bit(3 * q93 - 1), 1);
        assert_eq!(round_p_to_bit(3 * q93), 0); // tie → up, wraps to 0
        assert_eq!(round_p_to_bit(MASK_P), 0);
    }

    /// ξλ_i(T) is integral for every T ⊆ Z_32 with |T| ≤ 8 (we check the worst structured sets
    /// and many pseudo-random ones; debug builds assert exactness of the shift).
    #[test]
    fn xi_lambda_integrality() {
        let worst = [0u8, 16, 8, 24, 4, 12, 20, 28];
        let mut state = 12345u64;
        for t in 1..=MAX_T {
            let mut sets: Vec<Vec<u8>> = vec![worst[..t].to_vec(), (0..t as u8).collect()];
            for _ in 0..500 {
                let mut s = Vec::new();
                while s.len() < t {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    let x = ((state >> 33) % 32) as u8;
                    if !s.contains(&x) {
                        s.push(x);
                    }
                }
                sets.push(s);
            }
            for s in &sets {
                // Σ_i λ_i = 1 ⇒ Σ_i ξλ_i = ξ = 8.
                let mut sum = [0u128; 16];
                for &i in s {
                    let l = xi_lambda(i, s);
                    for m in 0..16 {
                        sum[m] = sum[m].wrapping_add(l[m]) & MASK_P;
                    }
                }
                let mut expect = [0u128; 16];
                expect[0] = XI as u128;
                assert_eq!(sum, expect, "set {s:?}");
            }
        }
    }
}
