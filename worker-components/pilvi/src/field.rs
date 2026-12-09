// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Constant-time 5×64-bit-limb arithmetic modulo the frozen prime q (SPEC.md §1).
//!
//! `Fq` is a bare limb vector. Whether it holds a Montgomery representative (a·2^320 mod q) or
//! a canonical integer is a property of the *use site* (see the module docs of `prf.rs`); both
//! are always fully reduced (< q). All operations run in time independent of the operand
//! values: no secret-dependent branches or memory accesses.

use zeroize::Zeroize;

pub(crate) const LIMBS: usize = 5;
pub(crate) type Limbs = [u64; LIMBS];

/// q = c·2^264 + d with c = ⌈2^(271/5)⌉ = 0x4984461aeb99d3, d = 0xf001 (SPEC.md §1).
/// q = 613401198614335552831892344111384452071717771555313143364838540671751846765077631362941237391361
pub(crate) const Q: Limbs = [0x000000000000f001, 0, 0, 0, 0x4984461aeb99d300];
/// −q^{-1} mod 2^64.
const QINV: u64 = 0x2a3fd2ef1f00efff;
/// 2^320 mod q (Montgomery one).
const R1: Limbs = [
    0xfffffffffffd2ffd,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x23732daf3d3286ff,
];
/// 2^640 mod q.
const R2: Limbs = [
    0xb0bd339f7717de34,
    0x2ae372e49e4f7669,
    0xd463cacc3ad2bc28,
    0x34d6594ba45677d3,
    0x1c525667ae460aed,
];
/// ψ = 7^((q−1)/512) mod q, canonical (7 is the smallest quadratic non-residue mod q).
pub(crate) const PSI: Limbs = [
    0xa1c4b1e07ef52908,
    0x5be86006461e4eb6,
    0x6b91586a9613dd98,
    0x845108965a179dc0,
    0x24454d6d06344508,
];
/// 2q and 3q (both < 2^320).
const Q2: Limbs = small_mul(Q, 2);
const Q3: Limbs = small_mul(Q, 3);
/// (q − 1)/2.
pub(crate) const HALF_Q: Limbs = half(Q);

const fn small_mul(q: Limbs, m: u64) -> Limbs {
    let mut r = [0u64; LIMBS];
    let mut c = 0u128;
    let mut i = 0;
    while i < LIMBS {
        let t = (q[i] as u128) * (m as u128) + c;
        r[i] = t as u64;
        c = t >> 64;
        i += 1;
    }
    assert!(c == 0);
    r
}

const fn half(q: Limbs) -> Limbs {
    let mut r = [0u64; LIMBS];
    let mut i = 0;
    while i < LIMBS {
        r[i] = (q[i] >> 1) | if i + 1 < LIMBS { q[i + 1] << 63 } else { 0 };
        i += 1;
    }
    r
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub(crate) struct Fq(pub(crate) Limbs);

impl Zeroize for Fq {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[inline(always)]
fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
    let t = (a as u128) + (b as u128) * (c as u128) + (carry as u128);
    (t as u64, (t >> 64) as u64)
}
#[inline(always)]
fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = (a as u128) + (b as u128) + (carry as u128);
    (t as u64, (t >> 64) as u64)
}
/// a − b − borrow, borrow ∈ {0, 1}; returns (diff, borrow_out ∈ {0, 1}).
#[inline(always)]
pub(crate) fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let t = (a as u128).wrapping_sub((b as u128) + (borrow as u128));
    (t as u64, ((t >> 64) as u64) & 1)
}

/// a − b over 5 limbs; returns (diff, mask) with mask = all-ones iff a < b.
#[inline(always)]
pub(crate) fn sub_limbs(a: &Limbs, b: &Limbs) -> (Limbs, u64) {
    let mut r = [0u64; LIMBS];
    let mut br = 0u64;
    for i in 0..LIMBS {
        let (d, b2) = sbb(a[i], b[i], br);
        r[i] = d;
        br = b2;
    }
    (r, br.wrapping_neg())
}

/// Constant-time `a < b`, as a `subtle::Choice`.
#[inline]
pub(crate) fn lt_limbs(a: &Limbs, b: &Limbs) -> subtle::Choice {
    subtle::Choice::from((sub_limbs(a, b).1 & 1) as u8)
}

/// mask ? a : b, limb-wise.
#[inline(always)]
fn select(mask: u64, a: &Limbs, b: &Limbs) -> Limbs {
    let mut r = [0u64; LIMBS];
    for i in 0..LIMBS {
        r[i] = (a[i] & mask) | (b[i] & !mask);
    }
    r
}

impl Fq {
    pub(crate) const ZERO: Self = Fq([0; LIMBS]);

    #[inline(always)]
    pub(crate) fn one() -> Self {
        Fq(R1)
    }

    /// Montgomery form of a canonical integer < q.
    #[inline]
    pub(crate) fn from_canonical(l: &Limbs) -> Self {
        Fq(*l).mul(&Fq(R2))
    }

    pub(crate) fn from_u64(x: u64) -> Self {
        Self::from_canonical(&[x, 0, 0, 0, 0])
    }

    /// Canonical integer in [0, q) of a Montgomery representative.
    #[inline]
    pub(crate) fn to_canonical(self) -> Limbs {
        self.mul(&Fq([1, 0, 0, 0, 0])).0
    }

    /// Subtract q iff l ≥ q (l < 2q).
    #[inline(always)]
    fn reduce_once(l: Limbs) -> Limbs {
        let (d, lt) = sub_limbs(&l, &Q);
        select(lt, &l, &d)
    }

    #[inline(always)]
    pub(crate) fn add(&self, o: &Self) -> Self {
        // q < 2^319, so a + b < 2^320: no carry out of the top limb.
        let mut s = [0u64; LIMBS];
        let mut c = 0u64;
        for (si, (a, b)) in s.iter_mut().zip(self.0.iter().zip(&o.0)) {
            let (v, c2) = adc(*a, *b, c);
            *si = v;
            c = c2;
        }
        Fq(Self::reduce_once(s))
    }

    #[inline(always)]
    pub(crate) fn sub(&self, o: &Self) -> Self {
        let (d, lt) = sub_limbs(&self.0, &o.0);
        let mut r = [0u64; LIMBS];
        let mut c = 0u64;
        for i in 0..LIMBS {
            let (v, c2) = adc(d[i], Q[i] & lt, c);
            r[i] = v;
            c = c2;
        }
        Fq(r)
    }

    #[inline(always)]
    pub(crate) fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline(always)]
    pub(crate) fn double(&self) -> Self {
        self.add(self)
    }

    /// Montgomery multiplication (CIOS): a·b·2^−320 mod q. Inputs < q, output < q.
    /// The zero middle limbs of q are compile-time constants, so the compiler drops those MACs.
    #[inline(always)]
    pub(crate) fn mul(&self, o: &Self) -> Self {
        let a = &self.0;
        let b = &o.0;
        let mut t = [0u64; LIMBS + 2];
        for &bi in b.iter() {
            let mut c = 0u64;
            for j in 0..LIMBS {
                let (lo, hi) = mac(t[j], a[j], bi, c);
                t[j] = lo;
                c = hi;
            }
            let (s, c2) = adc(t[LIMBS], c, 0);
            t[LIMBS] = s;
            t[LIMBS + 1] = c2;

            let m = t[0].wrapping_mul(QINV);
            let (_, mut c) = mac(t[0], m, Q[0], 0);
            for j in 1..LIMBS {
                let (lo, hi) = mac(t[j], m, Q[j], c);
                t[j - 1] = lo;
                c = hi;
            }
            let (s, c2) = adc(t[LIMBS], c, 0);
            t[LIMBS - 1] = s;
            t[LIMBS] = t[LIMBS + 1] + c2;
        }
        // result < 2q < 2^320, so t[LIMBS] == 0.
        debug_assert_eq!(t[LIMBS], 0);
        Fq(Self::reduce_once([t[0], t[1], t[2], t[3], t[4]]))
    }

    /// Constant-time square-and-multiply (masked select).
    pub(crate) fn pow(&self, e: &Limbs) -> Self {
        let mut r = Self::one();
        for i in (0..LIMBS).rev() {
            for bit in (0..64).rev() {
                r = r.mul(&r);
                let m = ((e[i] >> bit) & 1).wrapping_neg();
                r = Fq(select(m, &r.mul(self).0, &r.0));
            }
        }
        r
    }

    pub(crate) fn inv(&self) -> Self {
        let (qm2, _) = sub_limbs(&Q, &[2, 0, 0, 0, 0]);
        self.pow(&qm2)
    }
}

/// Uniform sampler step (SPEC.md §2.3): interpret 40 bytes as a little-endian 320-bit integer v;
/// accept iff v < 3q and return v mod q (canonical). Runs in constant time apart from the
/// accept/reject outcome itself, which only depends on public XOF output.
#[inline]
pub(crate) fn sample_from_40_bytes(b: &[u8]) -> Option<Limbs> {
    let mut v = [0u64; LIMBS];
    for (i, l) in v.iter_mut().enumerate() {
        *l = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    }
    let (_, lt3) = sub_limbs(&v, &Q3);
    if lt3 == 0 {
        // v ≥ 3q: reject.
        return None;
    }
    let (d1, lt1) = sub_limbs(&v, &Q);
    let (d2, lt2) = sub_limbs(&v, &Q2);
    let r = select(lt2, &d1, &d2);
    Some(select(lt1, &v, &r))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_are_consistent() {
        // QINV·q ≡ −1 mod 2^64.
        assert_eq!(QINV.wrapping_mul(Q[0]), u64::MAX);
        // q ≡ 1 mod 512.
        assert_eq!(Q[0] % 512, 1);
        // R2 = R1·2^320, i.e. mont(R2, 1) == R1.
        assert_eq!(Fq(R2).mul(&Fq([1, 0, 0, 0, 0])).0, R1);
        // ψ^256 = −1 and ψ = 7^((q−1)/512).
        let psi = Fq::from_canonical(&PSI);
        let mut p = psi;
        for _ in 0..8 {
            p = p.mul(&p);
        }
        assert_eq!(p, Fq::one().neg());
        let mut e = sub_limbs(&Q, &[1, 0, 0, 0, 0]).0;
        // (q−1)/512 = (q−1) >> 9
        for i in 0..LIMBS {
            e[i] = (e[i] >> 9) | if i + 1 < LIMBS { e[i + 1] << 55 } else { 0 };
        }
        assert_eq!(Fq::from_u64(7).pow(&e), psi);
        // 7 is the smallest QNR: Euler's criterion for 2..=7.
        let half = HALF_Q;
        for g in 2..7u64 {
            assert_eq!(Fq::from_u64(g).pow(&half), Fq::one(), "{g} should be a QR");
        }
        assert_eq!(Fq::from_u64(7).pow(&half), Fq::one().neg());
        // Fermat check for q's primality (the full BPSW check is in scripts/derive_params.py).
        let qm1 = sub_limbs(&Q, &[1, 0, 0, 0, 0]).0;
        for a in [2u64, 3, 5, 7, 11, 13] {
            assert_eq!(Fq::from_u64(a).pow(&qm1), Fq::one());
        }
    }

    #[test]
    fn arith() {
        let a = Fq::from_u64(123456789).inv();
        let b = Fq::from_u64(987654321).inv();
        let c = a.mul(&b).add(&a);
        assert_eq!(a.mul(&b), b.mul(&a));
        assert_eq!(a.add(&b).mul(&c), a.mul(&c).add(&b.mul(&c)));
        assert_eq!(a.sub(&b).add(&b), a);
        assert_eq!(a.mul(&a.inv()), Fq::one());
        assert_eq!(Fq::from_canonical(&a.to_canonical()), a);
        let qm1 = sub_limbs(&Q, &[1, 0, 0, 0, 0]).0;
        assert_eq!(Fq::from_canonical(&qm1), Fq::one().neg());
    }

    #[test]
    fn sampler_boundaries() {
        let to_bytes = |l: &Limbs| -> Vec<u8> { l.iter().flat_map(|x| x.to_le_bytes()).collect() };
        let q = Q;
        let (q2, _) = {
            let mut s = [0u64; LIMBS];
            let mut c = 0;
            for i in 0..LIMBS {
                let (v, c2) = adc(q[i], q[i], c);
                s[i] = v;
                c = c2;
            }
            (s, c)
        };
        let mut q3 = [0u64; LIMBS];
        let mut c = 0;
        for i in 0..LIMBS {
            let (v, c2) = adc(q2[i], q[i], c);
            q3[i] = v;
            c = c2;
        }
        assert_eq!(c, 0);
        let one = [1, 0, 0, 0, 0];
        assert_eq!(sample_from_40_bytes(&to_bytes(&[0; 5])), Some([0; 5]));
        assert_eq!(sample_from_40_bytes(&to_bytes(&q)), Some([0; 5]));
        assert_eq!(sample_from_40_bytes(&to_bytes(&q2)), Some([0; 5]));
        assert_eq!(
            sample_from_40_bytes(&to_bytes(&sub_limbs(&q, &one).0)),
            Some(sub_limbs(&q, &one).0)
        );
        assert_eq!(
            sample_from_40_bytes(&to_bytes(&sub_limbs(&q3, &one).0)),
            Some(sub_limbs(&q, &one).0)
        );
        assert_eq!(sample_from_40_bytes(&to_bytes(&q3)), None);
        assert_eq!(sample_from_40_bytes(&[0xff; 40]), None);
    }
}
