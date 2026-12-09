// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! R_q = Z_q[X]/(X^256 + 1): the negacyclic NTT (SPEC.md §1.2) and exact, constant-time
//! rounding Z_q → Z_{2^k} (SPEC.md §3.1).

use crate::field::{sbb, Fq, Limbs, HALF_Q, LIMBS, PSI, Q};
use std::sync::OnceLock;

/// Ring degree φ.
pub const PHI: usize = 256;
/// Size of the evaluation-point group: ζ_K = X^(512/K) = X^16.
pub const K: usize = 32;

pub(crate) type Poly = [Fq; PHI];
pub(crate) const ZERO_POLY: Poly = [Fq::ZERO; PHI];

#[inline]
pub(crate) fn brv8(x: usize) -> usize {
    (x as u8).reverse_bits() as usize
}

/// Odd exponent e_j ∈ [1, 511] such that NTT slot j holds the evaluation at ψ^{e_j}
/// (SPEC.md §1.2): e_j = 2·brv8(j) + 1.
#[inline]
pub(crate) fn slot_exponent(j: usize) -> usize {
    2 * brv8(j) + 1
}

pub(crate) struct Ctx {
    /// zetas[k] = ψ^{brv8(k)}, Montgomery form.
    #[allow(dead_code)] // forward NTT: tests now, coefficient-domain inputs (DKG) later
    zetas: [Fq; PHI],
    /// zetas_inv[k] = ψ^{−brv8(k)}, Montgomery form.
    zetas_inv: [Fq; PHI],
    /// 256^{−1}, Montgomery form.
    n_inv: Fq,
    /// ζ_32^j = ψ^{16 j}, j < 32, Montgomery form (used by the test dealer).
    pub(crate) zeta32_pow: [Fq; K],
    /// floor(2^448 / q), the Barrett constant for rounding.
    barrett_m: [u64; 3],
}

static CTX: OnceLock<Ctx> = OnceLock::new();

pub(crate) fn ctx() -> &'static Ctx {
    CTX.get_or_init(Ctx::new)
}

impl Ctx {
    fn new() -> Self {
        let psi = Fq::from_canonical(&PSI);
        let mut psi_pow = [Fq::ZERO; 512];
        psi_pow[0] = Fq::one();
        for i in 1..512 {
            psi_pow[i] = psi_pow[i - 1].mul(&psi);
        }
        assert_eq!(
            psi_pow[256],
            Fq::one().neg(),
            "ψ is not a primitive 512-th root of unity"
        );
        let mut zetas = [Fq::ZERO; PHI];
        let mut zetas_inv = [Fq::ZERO; PHI];
        for k in 0..PHI {
            let e = brv8(k);
            zetas[k] = psi_pow[e];
            zetas_inv[k] = psi_pow[(512 - e) % 512];
        }
        let mut zeta32_pow = [Fq::ZERO; K];
        for (j, z) in zeta32_pow.iter_mut().enumerate() {
            *z = psi_pow[16 * j];
        }

        // floor(2^448 / q) by binary long division.
        let mut rem = [0u64; LIMBS];
        let mut quo = [0u64; 3];
        for bit in (0..=448).rev() {
            let mut carry = u64::from(bit == 448);
            for r in rem.iter_mut() {
                let nc = *r >> 63;
                *r = (*r << 1) | carry;
                carry = nc;
            }
            let (d, lt) = crate::field::sub_limbs(&rem, &Q);
            if lt == 0 {
                rem = d;
                quo[bit / 64] |= 1 << (bit % 64);
            }
        }

        Ctx {
            zetas,
            zetas_inv,
            n_inv: Fq::from_u64(PHI as u64).inv(),
            zeta32_pow,
            barrett_m: quo,
        }
    }

    /// Forward negacyclic NTT (Cooley–Tukey, natural-order input, bit-reversed output):
    /// output slot j = a(ψ^{2·brv8(j)+1}).
    #[allow(dead_code)]
    pub(crate) fn ntt(&self, a: &mut Poly) {
        let mut k = 1;
        let mut len = 128;
        while len >= 1 {
            let mut start = 0;
            while start < PHI {
                let z = self.zetas[k];
                k += 1;
                for j in start..start + len {
                    let t = z.mul(&a[j + len]);
                    a[j + len] = a[j].sub(&t);
                    a[j] = a[j].add(&t);
                }
                start += 2 * len;
            }
            len >>= 1;
        }
    }

    /// Inverse of [`Ctx::ntt`] (Gentleman–Sande), including the 1/256 scaling.
    pub(crate) fn intt(&self, a: &mut Poly) {
        let mut len = 1;
        while len <= 128 {
            let blocks = PHI / (2 * len);
            for b in 0..blocks {
                let start = b * 2 * len;
                let zi = self.zetas_inv[blocks + b];
                for j in start..start + len {
                    let u = a[j];
                    let v = a[j + len];
                    a[j] = u.add(&v);
                    a[j + len] = u.sub(&v).mul(&zi);
                }
            }
            len <<= 1;
        }
        for x in a.iter_mut() {
            *x = x.mul(&self.n_inv);
        }
    }

    /// ⌊a⌉_{2^k} for a canonical a ∈ [0, q) and 1 ≤ k ≤ 95 (SPEC.md §3.1):
    /// floor((a·2^k + (q−1)/2) / q) mod 2^k. Exact and constant-time.
    ///
    /// Barrett: x = a·2^k + (q−1)/2 < 2^415, x_h = floor(x/2^256), M = floor(2^448/q),
    /// z = x_h·M/2^192 and est = floor(z). Then z ≤ x/q and
    /// x/q − z < 2^256/q + x_h/2^192 < 2^−62 + 2^−33 < 1, so floor(x/q) − est ∈ {0, 1}:
    /// a single masked correction is exact.
    pub(crate) fn round_q_to_pow2(&self, a: &Limbs, k: u32) -> u128 {
        debug_assert!((1..=95).contains(&k));
        // x = (a << k) + half_q, 7 limbs.
        let mut x = [0u64; 7];
        let ws = (k / 64) as usize;
        let bs = k % 64;
        for i in 0..LIMBS {
            if bs == 0 {
                x[i + ws] |= a[i];
            } else {
                x[i + ws] |= a[i] << bs;
                x[i + ws + 1] |= a[i] >> (64 - bs);
            }
        }
        let mut c = 0u64;
        for (i, xi) in x.iter_mut().enumerate() {
            let h = if i < LIMBS { HALF_Q[i] } else { 0 };
            let t = (*xi as u128) + (h as u128) + (c as u128);
            *xi = t as u64;
            c = (t >> 64) as u64;
        }
        // est = ((x >> 256) · M) >> 192
        let xh = [x[4], x[5], x[6]];
        let mut prod = [0u64; 6];
        for i in 0..3 {
            let mut c = 0u64;
            for j in 0..3 {
                let t = (prod[i + j] as u128)
                    + (xh[i] as u128) * (self.barrett_m[j] as u128)
                    + (c as u128);
                prod[i + j] = t as u64;
                c = (t >> 64) as u64;
            }
            prod[i + 3] = c;
        }
        let est = [prod[3], prod[4]];
        // r = x − est·q (fits in 7 limbs, non-negative)
        let mut eq = [0u64; 7];
        for i in 0..2 {
            let mut c = 0u64;
            for j in 0..LIMBS {
                let t = (eq[i + j] as u128) + (est[i] as u128) * (Q[j] as u128) + (c as u128);
                eq[i + j] = t as u64;
                c = (t >> 64) as u64;
            }
            eq[i + LIMBS] = c;
        }
        let mut r = [0u64; 7];
        let mut br = 0u64;
        for i in 0..7 {
            let (d, b) = sbb(x[i], eq[i], br);
            r[i] = d;
            br = b;
        }
        debug_assert_eq!(br, 0);
        // One masked correction: est += (r ≥ q).
        let mut br = 0u64;
        for (i, ri) in r.iter().enumerate() {
            let qi = if i < LIMBS { Q[i] } else { 0 };
            br = sbb(*ri, qi, br).1;
        }
        let ge = (br ^ 1) as u128;
        let est = ((est[0] as u128) | ((est[1] as u128) << 64)) + ge;
        est & ((1u128 << k) - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn negacyclic_schoolbook(a: &Poly, b: &Poly) -> Poly {
        let mut r = ZERO_POLY;
        for i in 0..PHI {
            for j in 0..PHI {
                let p = a[i].mul(&b[j]);
                if i + j < PHI {
                    r[i + j] = r[i + j].add(&p);
                } else {
                    r[i + j - PHI] = r[i + j - PHI].sub(&p);
                }
            }
        }
        r
    }

    fn pseudo_poly(seed: u64) -> Poly {
        let mut p = ZERO_POLY;
        let mut s = Fq::from_u64(seed).inv();
        for x in p.iter_mut() {
            s = s.mul(&s).add(&Fq::one());
            *x = s;
        }
        p
    }

    #[test]
    fn ntt_roundtrip_and_multiplication() {
        let c = ctx();
        let a = pseudo_poly(3);
        let b = pseudo_poly(5);
        let mut ah = a;
        c.ntt(&mut ah);
        let mut back = ah;
        c.intt(&mut back);
        assert_eq!(back, a);
        let mut bh = b;
        c.ntt(&mut bh);
        let mut prod = ZERO_POLY;
        for s in 0..PHI {
            prod[s] = ah[s].mul(&bh[s]);
        }
        c.intt(&mut prod);
        assert_eq!(prod, negacyclic_schoolbook(&a, &b));
    }

    /// The frozen slot convention: NTT(a)[j] = a(ψ^{2·brv8(j)+1}).
    #[test]
    fn slot_convention() {
        let c = ctx();
        let psi = Fq::from_canonical(&PSI);
        let a = pseudo_poly(9);
        let mut ah = a;
        c.ntt(&mut ah);
        for (j, ahj) in ah.iter().enumerate() {
            let pt = psi.pow(&[slot_exponent(j) as u64, 0, 0, 0, 0]);
            let mut acc = Fq::ZERO;
            for ai in a.iter().rev() {
                acc = acc.mul(&pt).add(ai);
            }
            assert_eq!(acc, *ahj, "slot {j}");
        }
    }

    /// Bit-serial reference for floor((a·2^k + (q−1)/2)/q) mod 2^k.
    fn round_ref(a: &Limbs, k: u32) -> u128 {
        let mut x = [0u64; 8];
        x[..LIMBS].copy_from_slice(a);
        for _ in 0..k {
            let mut c = 0;
            for xi in x.iter_mut() {
                let nc = *xi >> 63;
                *xi = (*xi << 1) | c;
                c = nc;
            }
        }
        let mut c = 0u128;
        for (i, xi) in x.iter_mut().enumerate() {
            let h = if i < LIMBS { HALF_Q[i] } else { 0 };
            let t = *xi as u128 + h as u128 + c;
            *xi = t as u64;
            c = t >> 64;
        }
        let mut rem = [0u64; LIMBS + 1];
        let mut quo: u128 = 0;
        for bit in (0..512).rev() {
            let b = (x[bit / 64] >> (bit % 64)) & 1;
            let mut c = b;
            for r in rem.iter_mut() {
                let nc = *r >> 63;
                *r = (*r << 1) | c;
                c = nc;
            }
            let mut q6 = [0u64; LIMBS + 1];
            q6[..LIMBS].copy_from_slice(&Q);
            let mut ge = true;
            for i in (0..LIMBS + 1).rev() {
                if rem[i] != q6[i] {
                    ge = rem[i] > q6[i];
                    break;
                }
            }
            if ge {
                let mut br = 0;
                for i in 0..LIMBS + 1 {
                    let (d, b2) = sbb(rem[i], q6[i], br);
                    rem[i] = d;
                    br = b2;
                }
                if bit < 128 {
                    quo |= 1u128 << bit;
                }
            }
        }
        quo & ((1u128 << k) - 1)
    }

    #[test]
    fn rounding_is_exact() {
        let c = ctx();
        let one = [1, 0, 0, 0, 0];
        let qm1 = crate::field::sub_limbs(&Q, &one).0;
        let hq1 = crate::field::sub_limbs(&HALF_Q, &[0xffff_ffff_ffff_ffff, 0, 0, 0, 0]).0;
        let mut cases: Vec<Limbs> = vec![[0; 5], one, qm1, HALF_Q, hq1];
        let mut s = Fq::from_u64(77).inv();
        for _ in 0..3000 {
            s = s.mul(&s).add(&Fq::one());
            cases.push(s.0);
        }
        for a in &cases {
            for k in [1u32, 2, 63, 64, 65, 94, 95] {
                assert_eq!(c.round_q_to_pow2(a, k), round_ref(a, k), "k={k} a={a:x?}");
            }
        }
        // q−1 rounds to 2^95 ≡ 0.
        assert_eq!(c.round_q_to_pow2(&qm1, 95), 0);
    }
}
