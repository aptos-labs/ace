// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! TEST-ONLY trusted dealer and direct PRF evaluation (feature `test-utils`).
//!
//! Production shares come from DKG/DKR and the root key r is never materialized. These helpers
//! exist for tests, benchmarks and known-answer vectors (SPEC.md §6).

use crate::field::{sample_from_40_bytes, Fq, Limbs};
use crate::hash::{UniformSampler, Y};
use crate::prf::{inner_product_coeff, PrfValue, Share};
use crate::ring::{ctx, slot_exponent, Poly, K, PHI, ZERO_POLY};
use crate::{Error, MAX_N, MAX_T, RANK, XI};
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Domain separator of the deterministic test dealer (SPEC.md §6).
pub const TEST_DEALER_DST: &[u8] = b"ACE-PQPRF-v1/TEST-DEALER";

/// The root PRF key r ∈ R_q^49 (NTT domain, Montgomery form). TEST-ONLY. Zeroized on drop.
#[derive(Clone)]
pub struct PrfKey {
    pub(crate) r: Vec<Poly>,
}

impl Zeroize for PrfKey {
    fn zeroize(&mut self) {
        for poly in self.r.iter_mut() {
            for x in poly.iter_mut() {
                x.zeroize();
            }
        }
    }
}
impl Drop for PrfKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for PrfKey {}

fn sample_polys(count: usize, next: &mut impl FnMut() -> Limbs) -> Vec<Poly> {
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

fn rng_element<R: RngCore + CryptoRng>(rng: &mut R) -> Limbs {
    let mut b = [0u8; 40];
    loop {
        rng.fill_bytes(&mut b);
        if let Some(v) = sample_from_40_bytes(&b) {
            b.zeroize();
            return v;
        }
    }
}

impl PrfKey {
    /// Uniform key from a CSPRNG.
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        PrfKey {
            r: sample_polys(RANK, &mut || rng_element(rng)),
        }
    }
}

fn check_deal_params(n: usize, t: usize) -> Result<(), Error> {
    if n == 0 || n > MAX_N {
        return Err(Error::InvalidParameters("n must be in 1..=20"));
    }
    if t == 0 || t > MAX_T || t > n {
        return Err(Error::InvalidParameters("t must be in 1..=min(n, 7)"));
    }
    Ok(())
}

fn zeroize_coeffs(coeffs: &mut [Vec<Poly>]) {
    for c in coeffs.iter_mut() {
        for poly in c.iter_mut() {
            for x in poly.iter_mut() {
                x.zeroize();
            }
        }
    }
}

/// s_i = Σ_{d<t} a_d · (X^{16 i})^d, evaluated per NTT slot j where X^{16 i} ↦ ζ_32^{i·e_j}.
fn evaluate_shares(coeffs: &[Vec<Poly>], n: usize) -> Vec<Share> {
    let c = ctx();
    let t = coeffs.len();
    (0..n)
        .map(|i| {
            let pts: Vec<Fq> = (0..PHI)
                .map(|j| c.zeta32_pow[(i * slot_exponent(j)) % K])
                .collect();
            let mut s = vec![ZERO_POLY; RANK];
            for (k, poly) in s.iter_mut().enumerate() {
                for (j, x) in poly.iter_mut().enumerate() {
                    let mut acc = coeffs[t - 1][k][j];
                    for d in (0..t - 1).rev() {
                        acc = acc.mul(&pts[j]).add(&coeffs[d][k][j]);
                    }
                    *x = acc;
                }
            }
            Share { idx: i as u8, s }
        })
        .collect()
}

/// Trusted dealer: f(X) = r + a_1 X + … + a_{t−1} X^{t−1} over R_q^49 with uniform a_d from
/// `rng`; returns the shares s_i = f(ζ_32^i) for i = 0..n−1. TEST-ONLY.
pub fn deal<R: RngCore + CryptoRng>(
    r: &PrfKey,
    n: usize,
    t: usize,
    rng: &mut R,
) -> Result<Vec<Share>, Error> {
    check_deal_params(n, t)?;
    let mut coeffs = vec![r.r.clone()];
    for _ in 1..t {
        coeffs.push(sample_polys(RANK, &mut || rng_element(rng)));
    }
    let shares = evaluate_shares(&coeffs, n);
    zeroize_coeffs(&mut coeffs);
    Ok(shares)
}

/// Deterministic test dealer (SPEC.md §6): SHAKE256("ACE-PQPRF-v1/TEST-DEALER" ‖ seed),
/// rejection-sampled exactly like H, yields the canonical NTT-domain coefficients of
/// a_0 = r, then a_1, …, a_{t−1} (each: ring element k outer, slot j inner). TEST-ONLY.
pub fn deal_from_seed(seed: &[u8], n: usize, t: usize) -> Result<(PrfKey, Vec<Share>), Error> {
    check_deal_params(n, t)?;
    let mut sampler = UniformSampler::new(TEST_DEALER_DST, seed);
    let mut next = || sampler.next();
    let mut coeffs: Vec<Vec<Poly>> = Vec::with_capacity(t);
    for _ in 0..t {
        coeffs.push(sample_polys(RANK, &mut next));
    }
    let shares = evaluate_shares(&coeffs, n);
    let key = PrfKey {
        r: coeffs.swap_remove(0),
    };
    zeroize_coeffs(&mut coeffs);
    Ok((key, shares))
}

/// Direct (non-threshold) PRF value ⌊ξ·rᵀy⌉_2 (SPEC.md §3.2). TEST-ONLY reference.
pub fn prf_direct(key: &PrfKey, y: &Y) -> PrfValue {
    let c = ctx();
    let mut acc = inner_product_coeff(&key.r, y);
    let mut bits = [0u8; PHI];
    for (b, a) in bits.iter_mut().zip(acc.iter()) {
        // ξ·a mod q by doublings (ξ = 8), on the canonical value held in the limbs.
        let mut z = *a;
        for _ in 0..XI.trailing_zeros() {
            z = z.double();
        }
        *b = c.round_q_to_pow2(&z.0, 1) as u8;
        z.zeroize();
    }
    for a in acc.iter_mut() {
        a.zeroize();
    }
    PrfValue::from_bits(&bits)
}
