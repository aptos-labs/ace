// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Shamir-sharing helpers over R_q^49 in the NTT domain (shared by the test dealer and DKR).
//!
//! A sharing polynomial F(Z) = Σ_d F_d Z^d has coefficients F_d ∈ R_q^49. Committee slot i
//! evaluates it at β_i = X^{16 i}; in NTT slot j that point is ζ_32^{(i·e_j) mod 32}
//! (SPEC.md §1.3). All values are Montgomery form; everything here is constant-time in the
//! coefficient values.

use crate::field::{sample_from_40_bytes, Fq, Limbs};
use crate::ring::{ctx, slot_exponent, Poly, K, PHI, ZERO_POLY};
use crate::RANK;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

/// `count` polynomials whose NTT-domain canonical coefficients come from `next`
/// (ring element outer, NTT slot inner), converted to Montgomery form.
pub(crate) fn sample_polys(count: usize, next: &mut impl FnMut() -> Limbs) -> Vec<Poly> {
    let mut v = vec![ZERO_POLY; count];
    for poly in v.iter_mut() {
        for x in poly.iter_mut() {
            let mut c = next();
            *x = Fq::from_canonical(&c);
            c.zeroize();
        }
    }
    v
}

/// One uniform canonical element from a CSPRNG (same 40-byte / 3q rejection rule as H).
pub(crate) fn rng_element<R: RngCore + CryptoRng>(rng: &mut R) -> Limbs {
    let mut b = [0u8; 40];
    loop {
        rng.fill_bytes(&mut b);
        if let Some(v) = sample_from_40_bytes(&b) {
            b.zeroize();
            return v;
        }
    }
}

pub(crate) fn zeroize_polys(v: &mut [Poly]) {
    for poly in v.iter_mut() {
        for x in poly.iter_mut() {
            x.zeroize();
        }
    }
}

/// F(β_i) for F given by its coefficients (lowest degree first), via Horner per NTT slot.
pub(crate) fn eval_at_slot(coeffs: &[&[Poly]], i: usize) -> Vec<Poly> {
    let c = ctx();
    let deg = coeffs.len();
    debug_assert!(deg >= 1);
    let pts: [Fq; PHI] = core::array::from_fn(|j| c.zeta32_pow[(i * slot_exponent(j)) % K]);
    let mut out = vec![ZERO_POLY; RANK];
    for (k, poly) in out.iter_mut().enumerate() {
        for (j, x) in poly.iter_mut().enumerate() {
            let mut acc = coeffs[deg - 1][k][j];
            for d in (0..deg - 1).rev() {
                acc = acc.mul(&pts[j]).add(&coeffs[d][k][j]);
            }
            *x = acc;
        }
    }
    out
}

pub(crate) fn add_assign(a: &mut [Poly], b: &[Poly]) {
    for (pa, pb) in a.iter_mut().zip(b) {
        for (x, y) in pa.iter_mut().zip(pb) {
            *x = x.add(y);
        }
    }
}

pub(crate) fn sub_assign(a: &mut [Poly], b: &[Poly]) {
    for (pa, pb) in a.iter_mut().zip(b) {
        for (x, y) in pa.iter_mut().zip(pb) {
            *x = x.sub(y);
        }
    }
}

/// Constant-time equality of two module elements.
pub(crate) fn ct_eq_polys(a: &[Poly], b: &[Poly]) -> bool {
    use subtle::ConstantTimeEq;
    let mut acc = subtle::Choice::from(u8::from(a.len() == b.len()));
    for (pa, pb) in a.iter().zip(b) {
        for (x, y) in pa.iter().zip(pb) {
            for (u, v) in x.0.iter().zip(&y.0) {
                acc &= u.ct_eq(v);
            }
        }
    }
    bool::from(acc)
}
