// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! DKR Option C: mask-and-open resharing, off-chain math (SPEC.md §10).
//!
//! Flow for one secret (old committee (n, t, f) → new committee (n', t', f')):
//! 1. Each dealer j samples a [`DualPolynomial`] (a_j toward the old committee, b_j toward the new
//!    one, a_j(0) = b_j(0) = ρ_j) and deals a_j(β_i) / b_j(β_k) through a dual `pq_vss`
//!    session ([`crate::vss::Dealing::dual`], Π_LA over the joint code).
//! 2. Q_ρ = every dealing that succeeded in the dealing phase (at least n − f of them; fixed on
//!    chain by `pq_dkr`, protocols.md §6.4). Old holder i computes ρ_i = Σ_{j∈Q_ρ} a_j(β_i)
//!    ([`aggregate`]), adds it to its share and sends y_i = s_i + ρ_i ([`masked_opening`]) to
//!    every new holder. The y_i lie on Δ = S + A, so they open the masked secret Δ(0) = r + ρ.
//! 3. New holder k decodes x = Δ(0) = r + ρ from the y_i ([`decode_masked_openings`]),
//!    subtracts its share of the mask, s'_k = x − Σ_{j∈Q_ρ} b_j(β_k) ([`assemble_new_share`]),
//!    and ACKs with [`opening_digest`]`(session, x)`.

use crate::decode::check_params;
use crate::field::Fq;
use crate::hash::UniformSampler;
use crate::prf::{validate_indices, Share};
use crate::ring::{ctx, slot_exponent, Poly, K, PHI};
use crate::serialize::{module_body, module_from_body};
use crate::sharing::{
    add_assign, ct_eq_polys, eval_at_slot, rng_element, sample_polys, sub_assign, zeroize_polys,
};
use crate::{Error, MAX_N, MAX_T, RANK};
use core::borrow::Borrow;
use rand_core::{CryptoRng, RngCore};
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Domain separator of the seeded dual dealing (SPEC.md §10.1).
pub const DKR_DUAL_DEAL_DST: &[u8] = b"ACE-PQPRF-v1/DKR-DUAL-DEAL";
/// Domain separator of the opening digest (SPEC.md §10.5).
pub const DKR_DIGEST_DST: &[u8] = b"ACE-PQPRF-v1/DKR-X";
/// Domain separator of the decoder's local projection Π (SPEC.md §10.3; local, non-normative).
const DKR_PI_DST: &[u8] = b"ACE-PQPRF-v1/DKR-PI";
/// Fresh projections tried before giving up (each fails only with probability ≲ 2^−300).
const PI_ATTEMPTS: u8 = 4;
/// Number of S-slots: S = Z_q[Y]/(Y^16 + 1) ≅ Z_q^16.
const S_SLOTS: usize = 16;

fn check_threshold(t: usize) -> Result<(), Error> {
    if t == 0 || t > MAX_T {
        return Err(Error::InvalidParameters("threshold must be in 1..=7"));
    }
    Ok(())
}

fn check_committee(n: usize, t: usize) -> Result<(), Error> {
    if n == 0 || n > MAX_N || t > n {
        return Err(Error::InvalidParameters(
            "committee size must be in max(1, t)..=20",
        ));
    }
    Ok(())
}

/// One dealer's dual sharing polynomial pair (a, b) over R_q^54 with a(0) = b(0) = c_0.
///
/// Coefficient layout (shared with the on-chain joint-code VSS):
/// `[c_0, a_1, …, a_{t−1}, b_1, …, b_{t'−1}]`, i.e. t + t' − 1 elements of R_q^54.
/// Held in the NTT domain (Montgomery form). Zeroized on drop.
#[derive(Clone)]
pub struct DualPolynomial {
    t_old: usize,
    t_new: usize,
    coeffs: Vec<Vec<Poly>>,
}

impl Zeroize for DualPolynomial {
    fn zeroize(&mut self) {
        for c in self.coeffs.iter_mut() {
            zeroize_polys(c);
        }
    }
}
impl Drop for DualPolynomial {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for DualPolynomial {}

impl core::fmt::Debug for DualPolynomial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "DualPolynomial {{ t_old: {}, t_new: {}, coeffs: <redacted> }}",
            self.t_old, self.t_new
        )
    }
}

impl DualPolynomial {
    fn sample(
        t_old: usize,
        t_new: usize,
        next: &mut impl FnMut() -> crate::field::Limbs,
    ) -> Result<Self, Error> {
        check_threshold(t_old)?;
        check_threshold(t_new)?;
        let coeffs = (0..t_old + t_new - 1)
            .map(|_| sample_polys(RANK, next))
            .collect();
        Ok(DualPolynomial {
            t_old,
            t_new,
            coeffs,
        })
    }

    /// Uniform c_0, a_1..a_{t−1}, b_1..b_{t'−1} from a CSPRNG.
    pub fn random<R: RngCore + CryptoRng>(
        t_old: usize,
        t_new: usize,
        rng: &mut R,
    ) -> Result<Self, Error> {
        Self::sample(t_old, t_new, &mut || rng_element(rng))
    }

    /// Deterministic variant (SPEC.md §10.1): SHAKE256("ACE-PQPRF-v1/DKR-DUAL-DEAL" ‖ seed),
    /// rejection-sampled as in §2.3, gives the canonical NTT-domain coefficients in layout order
    /// (each: ring element k outer, NTT slot j inner). The seed must be secret.
    pub fn from_seed(seed: &[u8], t_old: usize, t_new: usize) -> Result<Self, Error> {
        let mut s = UniformSampler::new(DKR_DUAL_DEAL_DST, seed);
        Self::sample(t_old, t_new, &mut || s.next())
    }

    /// Degree bound + 1 of a (old committee threshold t).
    pub fn t_old(&self) -> usize {
        self.t_old
    }

    /// Degree bound + 1 of b (new committee threshold t').
    pub fn t_new(&self) -> usize {
        self.t_new
    }

    fn a_coeffs(&self) -> Vec<&[Poly]> {
        let mut v: Vec<&[Poly]> = vec![&self.coeffs[0]];
        v.extend(self.coeffs[1..self.t_old].iter().map(|c| c.as_slice()));
        v
    }

    fn b_coeffs(&self) -> Vec<&[Poly]> {
        let mut v: Vec<&[Poly]> = vec![&self.coeffs[0]];
        v.extend(self.coeffs[self.t_old..].iter().map(|c| c.as_slice()));
        v
    }

    /// a(β_i) for old committee slot i (returned as a [`Share`] with index i).
    pub fn eval_old(&self, i: u8) -> Result<Share, Error> {
        if i as usize >= MAX_N {
            return Err(Error::InvalidIndex(i));
        }
        Ok(Share {
            idx: i,
            s: eval_at_slot(&self.a_coeffs(), i as usize),
        })
    }

    /// b(β_k) for new committee slot k (returned as a [`Share`] with index k).
    pub fn eval_new(&self, k: u8) -> Result<Share, Error> {
        if k as usize >= MAX_N {
            return Err(Error::InvalidIndex(k));
        }
        Ok(Share {
            idx: k,
            s: eval_at_slot(&self.b_coeffs(), k as usize),
        })
    }

    /// All evaluations: (a(β_0..β_{n−1}), b(β_0..β_{n'−1})). Each committee is indexed from 0.
    pub fn deal(&self, n_old: usize, n_new: usize) -> Result<(Vec<Share>, Vec<Share>), Error> {
        check_committee(n_old, self.t_old)?;
        check_committee(n_new, self.t_new)?;
        let old = (0..n_old as u8)
            .map(|i| self.eval_old(i))
            .collect::<Result<_, _>>()?;
        let new = (0..n_new as u8)
            .map(|k| self.eval_new(k))
            .collect::<Result<_, _>>()?;
        Ok((old, new))
    }

    /// The coefficients in layout order, each R_q element in the on-chain `pq_rq` wire form:
    /// coefficient domain, 256 × 5 little-endian u64 limbs, canonical. Shape:
    /// `[t + t' − 1][54][1280]`. Secret material: the caller must zeroize.
    pub fn coefficients_pq_rq(&self) -> Vec<Vec<Vec<u64>>> {
        let mut cd = self.coefficient_domain();
        let out = cd
            .iter()
            .map(|coef| {
                coef.iter()
                    .map(|p| {
                        let mut out = Vec::with_capacity(PHI * 5);
                        for x in p.iter() {
                            out.extend_from_slice(&x.to_canonical());
                        }
                        out
                    })
                    .collect()
            })
            .collect();
        for c in cd.iter_mut() {
            zeroize_polys(c);
        }
        out
    }

    /// The coefficients in layout order, each ring element INTT'd to the coefficient domain
    /// (still Montgomery form). Secret material: the caller must zeroize.
    pub(crate) fn coefficient_domain(&self) -> Vec<Vec<Poly>> {
        let c = ctx();
        self.coeffs
            .iter()
            .map(|coef| {
                coef.iter()
                    .map(|poly| {
                        let mut p = *poly;
                        c.intt(&mut p);
                        p
                    })
                    .collect()
            })
            .collect()
    }

    /// Overwrites the shared constant c_0 (NTT domain, Montgomery form, RANK ring elements).
    pub(crate) fn set_constant(&mut self, c0: &[Poly]) {
        debug_assert_eq!(c0.len(), RANK);
        self.coeffs[0].copy_from_slice(c0);
    }
}

/// Σ of several shares at the same committee slot, e.g. ρ_i = Σ_{j∈Q_ρ} a_j(β_i) or
/// Σ_{j∈Q_ρ} b_j(β_k).
pub fn aggregate<P: Borrow<Share>>(parts: &[P]) -> Result<Share, Error> {
    let first = parts
        .first()
        .ok_or(Error::InvalidParameters(
            "aggregate needs at least one share",
        ))?
        .borrow();
    let mut acc = first.clone();
    for p in &parts[1..] {
        let p = p.borrow();
        if p.idx != first.idx {
            return Err(Error::InvalidParameters(
                "aggregate: shares at different slots",
            ));
        }
        add_assign(&mut acc.s, &p.s);
    }
    Ok(acc)
}

/// y_i = s_i + ρ_i (SPEC.md §10.2): the old share masked with this slot's share of the mask.
/// Both must be at the same old committee slot.
pub fn masked_opening(rho_i: &Share, s_i: &Share) -> Result<Share, Error> {
    if rho_i.idx != s_i.idx {
        return Err(Error::InvalidParameters(
            "masked_opening: ρ_i and s_i at different slots",
        ));
    }
    let mut y = s_i.clone();
    add_assign(&mut y.s, &rho_i.s);
    Ok(y)
}

/// The opened value x = Δ(0) = r + ρ ∈ R_q^54 (NTT domain), the masked secret. Zeroized on
/// drop: delete it after the new share is persisted.
#[derive(Clone)]
pub struct OpenedValue {
    pub(crate) v: Vec<Poly>,
}

impl OpenedValue {
    /// Headerless ACE-PQPRF-v1 module-element body (SPEC.md §4): 551,232 bytes.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        module_body(&self.v)
    }

    /// Strict inverse of [`OpenedValue::to_bytes`].
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        Ok(OpenedValue {
            v: module_from_body(b)?,
        })
    }

    /// Constant-time equality.
    pub fn ct_eq(&self, other: &OpenedValue) -> bool {
        ct_eq_polys(&self.v, &other.v)
    }
}

impl Zeroize for OpenedValue {
    fn zeroize(&mut self) {
        zeroize_polys(&mut self.v);
    }
}
impl Drop for OpenedValue {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for OpenedValue {}
impl core::fmt::Debug for OpenedValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OpenedValue(<redacted>)")
    }
}

/// Result of [`decode_masked_openings`].
#[derive(Debug)]
pub struct DecodedOpening {
    /// x = Δ(0).
    pub x: OpenedValue,
    /// Old committee slots whose y_i disagree with Δ, ascending. (Missing senders are not
    /// listed.)
    pub disagreeing: Vec<u8>,
}

/// Point β_i in S-slot c: ζ_32^{i·(2c+1)} (Montgomery).
fn s_point(i: u8, c: usize) -> Fq {
    ctx().zeta32_pow[(i as usize * (2 * c + 1)) % K]
}

/// S-slot of NTT slot j: e_j ≡ 2c + 1 (mod 32).
fn s_slot_of(j: usize) -> usize {
    ((slot_exponent(j) % K) - 1) / 2
}

/// Evaluate a polynomial (lowest degree first) at z.
fn poly_eval(p: &[Fq], z: &Fq) -> Fq {
    let mut acc = Fq::ZERO;
    for c in p.iter().rev() {
        acc = acc.mul(z).add(c);
    }
    acc
}

/// Solve A·u = rhs over Z_q (A: rows × cols). Returns one solution (free variables = 0) or
/// None if inconsistent. Variable-time: only used on public data.
fn solve(mut a: Vec<Vec<Fq>>, mut rhs: Vec<Fq>, cols: usize) -> Option<Vec<Fq>> {
    let rows = a.len();
    let mut pivot_cols = Vec::new();
    let mut r = 0;
    for col in 0..cols {
        if r == rows {
            break;
        }
        let Some(p) = (r..rows).find(|&i| a[i][col] != Fq::ZERO) else {
            continue;
        };
        a.swap(r, p);
        rhs.swap(r, p);
        let inv = a[r][col].inv();
        for x in a[r].iter_mut() {
            *x = x.mul(&inv);
        }
        rhs[r] = rhs[r].mul(&inv);
        let pivot_row = a[r].clone();
        let pivot_rhs = rhs[r];
        for (i, row) in a.iter_mut().enumerate() {
            if i != r && row[col] != Fq::ZERO {
                let factor = row[col];
                for (x, p) in row[col..].iter_mut().zip(&pivot_row[col..]) {
                    *x = x.sub(&factor.mul(p));
                }
                rhs[i] = rhs[i].sub(&factor.mul(&pivot_rhs));
            }
        }
        pivot_cols.push(col);
        r += 1;
    }
    // Inconsistent iff a zero row has a nonzero right-hand side.
    if rhs[r..].iter().any(|v| *v != Fq::ZERO) {
        return None;
    }
    let mut u = vec![Fq::ZERO; cols];
    for (row, &col) in pivot_cols.iter().enumerate() {
        u[col] = rhs[row];
    }
    Some(u)
}

/// Berlekamp–Welch over Z_q: the unique polynomial P (deg ≤ t−1) with P(z_i) = y_i for all but
/// at most e = ⌊(m−t)/2⌋ positions. Returns the disagreeing positions, or None if no such P
/// exists. Variable-time (public data).
fn berlekamp_welch(z: &[Fq], y: &[Fq], t: usize) -> Option<Vec<usize>> {
    let m = z.len();
    debug_assert!(m >= t);
    // Fast path: the first t points determine P; check the rest.
    let fast = interpolate_coeffs(&z[..t], &y[..t]);
    if (t..m).all(|i| poly_eval(&fast, &z[i]) == y[i]) {
        return Some(Vec::new());
    }
    let e = (m - t) / 2;
    if e == 0 {
        return None;
    }
    // Unknowns: Q_0..Q_{e+t−1}, E_0..E_{e−1} (E monic of degree e).
    // Row i: Σ_l Q_l z_i^l − y_i Σ_{l<e} E_l z_i^l = y_i z_i^e.
    let cols = 2 * e + t;
    let mut a = Vec::with_capacity(m);
    let mut rhs = Vec::with_capacity(m);
    for i in 0..m {
        let mut row = Vec::with_capacity(cols);
        let mut pw = Fq::one();
        let mut pows = Vec::with_capacity(e + t);
        for _ in 0..e + t {
            pows.push(pw);
            pw = pw.mul(&z[i]);
        }
        row.extend_from_slice(&pows);
        for p in pows.iter().take(e) {
            row.push(y[i].mul(p).neg());
        }
        a.push(row);
        rhs.push(y[i].mul(&pows[e]));
    }
    let u = solve(a, rhs, cols)?;
    let q: Vec<Fq> = u[..e + t].to_vec();
    let mut ep: Vec<Fq> = u[e + t..].to_vec();
    ep.push(Fq::one());
    // P = Q / E (E monic); the remainder must vanish.
    let mut rem = q;
    let mut quot = vec![Fq::ZERO; t];
    for d in (e..e + t).rev() {
        let coef = rem[d];
        quot[d - e] = coef;
        if coef != Fq::ZERO {
            for (l, el) in ep.iter().enumerate() {
                let sub = coef.mul(el);
                rem[d - e + l] = rem[d - e + l].sub(&sub);
            }
        }
    }
    if rem[..e].iter().any(|v| *v != Fq::ZERO) {
        return None;
    }
    let errors: Vec<usize> = (0..m)
        .filter(|&i| poly_eval(&quot, &z[i]) != y[i])
        .collect();
    if errors.len() > e {
        return None;
    }
    Some(errors)
}

/// Coefficients of the polynomial through (z_i, y_i), i < t (Newton → monomial). Public data.
fn interpolate_coeffs(z: &[Fq], y: &[Fq]) -> Vec<Fq> {
    let t = z.len();
    // Lagrange: P = Σ_i y_i Π_{k≠i} (Z − z_k)/(z_i − z_k).
    let mut out = vec![Fq::ZERO; t];
    for i in 0..t {
        let mut basis = vec![Fq::one()];
        let mut den = Fq::one();
        for k in 0..t {
            if k == i {
                continue;
            }
            // basis *= (Z − z_k)
            let mut nb = vec![Fq::ZERO; basis.len() + 1];
            for (d, b) in basis.iter().enumerate() {
                nb[d + 1] = nb[d + 1].add(b);
                nb[d] = nb[d].sub(&b.mul(&z[k]));
            }
            basis = nb;
            den = den.mul(&z[i].sub(&z[k]));
        }
        let s = y[i].mul(&den.inv());
        for (o, b) in out.iter_mut().zip(&basis) {
            *o = o.add(&b.mul(&s));
        }
    }
    out
}

/// Inverses of the Lagrange denominators Π_{k≠i} (z_i − z_k).
fn lagrange_den_inv(z: &[Fq]) -> Vec<Fq> {
    (0..z.len())
        .map(|i| {
            let mut den = Fq::one();
            for (k, zk) in z.iter().enumerate() {
                if k != i {
                    den = den.mul(&z[i].sub(zk));
                }
            }
            den.inv()
        })
        .collect()
}

/// Lagrange basis values L_i(w) = Π_{k≠i}(w − z_k) / Π_{k≠i}(z_i − z_k).
fn lagrange_at(z: &[Fq], den_inv: &[Fq], w: &Fq) -> Vec<Fq> {
    (0..z.len())
        .map(|i| {
            let mut num = Fq::one();
            for (k, zk) in z.iter().enumerate() {
                if k != i {
                    num = num.mul(&w.sub(zk));
                }
            }
            num.mul(&den_inv[i])
        })
        .collect()
}

/// The decoder's local random S-linear projection Π, held as Montgomery weights τ[k][j]:
/// Π(v)_c = Σ_{(k, j): s_slot(j) = c} τ[k][j]·v̂_k[j].
fn sample_pi(pi_seed: &[u8; 32], attempt: u8) -> Vec<Poly> {
    let mut msg = pi_seed.to_vec();
    msg.push(attempt);
    let mut s = UniformSampler::new(DKR_PI_DST, &msg);
    sample_polys(RANK, &mut || s.next())
}

fn project(v: &[Poly], tau: &[Poly], slot_of: &[usize; PHI]) -> [Fq; S_SLOTS] {
    let mut out = [Fq::ZERO; S_SLOTS];
    for (vk, tk) in v.iter().zip(tau) {
        for j in 0..PHI {
            let c = slot_of[j];
            out[c] = out[c].add(&vk[j].mul(&tk[j]));
        }
    }
    out
}

/// Decode the masked openings received by one new holder (SPEC.md §10.3).
///
/// `received` holds y_i for distinct old committee slots i < n (missing senders are simply
/// absent). Returns x = Δ(0) for the unique Δ of degree ≤ t−1 that agrees, in full, with at least
/// t + f received values, plus the slots that disagree. Correct whenever at most f of the
/// n old holders are faulty (wrong or missing) and n ≥ t + 2f.
///
/// `pi_seed` drives the local projection used to locate bad senders. It must be fresh local
/// randomness (unknown to senders when they send). The output never depends on it: every
/// candidate is verified in full before it is returned.
///
/// Errors: [`Error::NotEnoughResponses`] if fewer than t + f values are given;
/// [`Error::NoConsistentSet`] if no degree-(t−1) polynomial agrees with t + f of them.
pub fn decode_masked_openings<P: Borrow<Share>>(
    received: &[P],
    n: usize,
    t: usize,
    f: usize,
    pi_seed: &[u8; 32],
) -> Result<DecodedOpening, Error> {
    check_params(n, t, f)?;
    validate_indices(received.iter().map(|r| r.borrow().idx), n)?;
    let need = t + f;
    if received.len() < need {
        return Err(Error::NotEnoughResponses {
            got: received.len(),
            need,
        });
    }
    // Work in ascending slot order so the choice of interpolation set is canonical.
    let mut ys: Vec<&Share> = received.iter().map(|r| r.borrow()).collect();
    ys.sort_by_key(|y| y.idx);
    let m = ys.len();
    let slot_of: [usize; PHI] = core::array::from_fn(s_slot_of);

    for attempt in 0..PI_ATTEMPTS {
        // 1. Project every y_i to S ≅ Z_q^16 and run Berlekamp–Welch per S-slot.
        let tau = sample_pi(pi_seed, attempt);
        let proj: Vec<[Fq; S_SLOTS]> = ys.iter().map(|y| project(&y.s, &tau, &slot_of)).collect();
        let mut bad = vec![false; m];
        for c in 0..S_SLOTS {
            let z: Vec<Fq> = ys.iter().map(|y| s_point(y.idx, c)).collect();
            let v: Vec<Fq> = proj.iter().map(|p| p[c]).collect();
            let errs = berlekamp_welch(&z, &v, t).ok_or(Error::NoConsistentSet)?;
            for e in errs {
                bad[e] = true;
            }
        }
        let good: Vec<usize> = (0..m).filter(|&i| !bad[i]).collect();
        if good.len() < need {
            return Err(Error::NoConsistentSet);
        }

        // 2. Interpolate the full value from the first t good senders.
        let tset: Vec<usize> = good[..t].to_vec();
        let mut den_inv = Vec::with_capacity(S_SLOTS);
        let mut zs = Vec::with_capacity(S_SLOTS);
        for c in 0..S_SLOTS {
            let z: Vec<Fq> = tset.iter().map(|&i| s_point(ys[i].idx, c)).collect();
            den_inv.push(lagrange_den_inv(&z));
            zs.push(z);
        }
        let combine = |w: &[Vec<Fq>]| -> Vec<Poly> {
            let mut out = vec![crate::ring::ZERO_POLY; RANK];
            for (k, poly) in out.iter_mut().enumerate() {
                for (j, x) in poly.iter_mut().enumerate() {
                    let c = slot_of[j];
                    let mut acc = Fq::ZERO;
                    for (a, &i) in tset.iter().enumerate() {
                        acc = acc.add(&w[c][a].mul(&ys[i].s[k][j]));
                    }
                    *x = acc;
                }
            }
            out
        };
        let lam0: Vec<Vec<Fq>> = (0..S_SLOTS)
            .map(|c| lagrange_at(&zs[c], &den_inv[c], &Fq::ZERO))
            .collect();

        // 3. Check every remaining good sender in full.
        let mut consistent = true;
        'senders: for &g in &good[t..] {
            let w: Vec<Vec<Fq>> = (0..S_SLOTS)
                .map(|c| lagrange_at(&zs[c], &den_inv[c], &s_point(ys[g].idx, c)))
                .collect();
            for (k, yg) in ys[g].s.iter().enumerate() {
                for (j, (ygj, &c)) in yg.iter().zip(slot_of.iter()).enumerate() {
                    let mut acc = Fq::ZERO;
                    for (a, &i) in tset.iter().enumerate() {
                        acc = acc.add(&w[c][a].mul(&ys[i].s[k][j]));
                    }
                    if acc != *ygj {
                        consistent = false;
                        break 'senders;
                    }
                }
            }
        }
        if consistent {
            let disagreeing = (0..m).filter(|&i| bad[i]).map(|i| ys[i].idx).collect();
            return Ok(DecodedOpening {
                x: OpenedValue { v: combine(&lam0) },
                disagreeing,
            });
        }
        // A projection missed an error (probability ≲ 2^−300): retry with a fresh Π.
    }
    Err(Error::NoConsistentSet)
}

/// s'_k = x − Σ_{j∈Q_ρ} b_j(β_k) (SPEC.md §10.4): the opened value minus this slot's share of
/// the mask. `b_sum` comes from [`aggregate`]; the result has its index.
pub fn assemble_new_share(b_sum: &Share, x: &OpenedValue) -> Share {
    let mut s = Share {
        idx: b_sum.idx,
        s: x.v.clone(),
    };
    sub_assign(&mut s.s, &b_sum.s);
    s
}

/// d = SHA3-256("ACE-PQPRF-v1/DKR-X" ‖ dkr_session ‖ x) with dkr_session the 32-byte address of
/// the session `x` was reconstructed in (the node passes its `pq_recon` session) and x its
/// 551,232-byte module-element body (SPEC.md §10.5).
pub fn opening_digest(dkr_session: &[u8; 32], x: &OpenedValue) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(DKR_DIGEST_DST);
    h.update(dkr_session);
    h.update(&*x.to_bytes());
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fq(v: u64) -> Fq {
        Fq::from_u64(v)
    }

    #[test]
    fn berlekamp_welch_small() {
        // P(Z) = 3 + 5Z + 7Z^2, t = 3, m = 9 points → corrects up to 3 errors.
        let p = [fq(3), fq(5), fq(7)];
        let z: Vec<Fq> = (0..9).map(|i| s_point(i, 2)).collect();
        let mut y: Vec<Fq> = z.iter().map(|zi| poly_eval(&p, zi)).collect();
        assert_eq!(berlekamp_welch(&z, &y, 3), Some(vec![]));
        y[0] = y[0].add(&fq(1));
        y[4] = fq(99);
        y[8] = y[8].neg();
        assert_eq!(berlekamp_welch(&z, &y, 3), Some(vec![0, 4, 8]));
        y[6] = fq(1);
        assert_eq!(berlekamp_welch(&z, &y, 3), None);
    }

    #[test]
    fn s_slot_classes_are_balanced() {
        let mut cnt = [0usize; S_SLOTS];
        for j in 0..PHI {
            cnt[s_slot_of(j)] += 1;
        }
        assert!(cnt.iter().all(|&c| c == 16));
    }

    /// `coefficients_pq_rq` matches the on-chain `pq_rq::eval_at_root` semantics: evaluating the
    /// exported coefficient-domain coefficients at β_i by signed rotations gives a(β_i) / b(β_k).
    #[test]
    fn pq_rq_export_matches_rotation_evaluation() {
        let d = DualPolynomial::from_seed(b"pq_rq export", 3, 2).unwrap();
        let co = d.coefficients_pq_rq();
        assert_eq!(co.len(), 4);
        let to_fq = |limbs: &[u64]| -> Vec<Fq> {
            limbs
                .chunks(5)
                .map(|l| Fq::from_canonical(&[l[0], l[1], l[2], l[3], l[4]]))
                .collect()
        };
        // Σ_l z_l · X^{16 i l} in coefficient form.
        let eval_rot = |parts: &[&Vec<Vec<u64>>], i: usize, k: usize| -> Vec<Fq> {
            let mut out = vec![Fq::ZERO; PHI];
            for (l, z) in parts.iter().enumerate() {
                let zc = to_fq(&z[k]);
                let shift = (16 * i * l) % 512;
                for (m, v) in zc.iter().enumerate() {
                    let pos = (m + shift) % 512;
                    if pos < PHI {
                        out[pos] = out[pos].add(v);
                    } else {
                        out[pos - PHI] = out[pos - PHI].sub(v);
                    }
                }
            }
            out
        };
        let a_parts = [&co[0], &co[1], &co[2]];
        let b_parts = [&co[0], &co[3]];
        let c = ctx();
        for i in [0usize, 1, 7, 19] {
            for (parts, share) in [
                (&a_parts[..], d.eval_old(i as u8).unwrap()),
                (&b_parts[..], d.eval_new(i as u8).unwrap()),
            ] {
                for k in [0usize, 13, RANK - 1] {
                    let mut p = share.s[k];
                    c.intt(&mut p);
                    assert_eq!(
                        eval_rot(parts, i, k),
                        p.to_vec(),
                        "slot {i}, ring element {k}"
                    );
                }
            }
        }
    }

    /// Beyond the fault bound guarantees end: f+1 colluding senders that know t−1 honest
    /// openings can make a different degree-(t−1) polynomial agree with t+f values. The decoder
    /// then returns its constant term (and blames honest senders). Documented in SPEC.md §10.3.
    #[test]
    fn coalition_of_f_plus_one_can_mislead() {
        let (n, t, f) = (4usize, 2usize, 1usize);
        let d = DualPolynomial::from_seed(b"coalition", t, 1).unwrap();
        let mut ys: Vec<Share> = (0..n as u8).map(|i| d.eval_old(i).unwrap()).collect();
        let honest = decode_masked_openings(&ys, n, t, f, &[0u8; 32]).unwrap();
        // E(Z) = δ·(Z − β_0): zero at the kept honest sender 0, degree t−1 = 1.
        let mut smp = UniformSampler::new(b"coalition-delta", b"");
        let delta = sample_polys(RANK, &mut || smp.next());
        let c = ctx();
        for b in [2usize, 3] {
            for (k, dk) in delta.iter().enumerate() {
                for (j, dkj) in dk.iter().enumerate() {
                    let zb = c.zeta32_pow[(b * slot_exponent(j)) % K];
                    let z0 = c.zeta32_pow[0];
                    let e = dkj.mul(&zb.sub(&z0));
                    ys[b].s[k][j] = ys[b].s[k][j].add(&e);
                }
            }
        }
        let out = decode_masked_openings(&ys, n, t, f, &[1u8; 32]).unwrap();
        assert!(!out.x.ct_eq(&honest.x));
        assert_eq!(out.disagreeing, vec![1]);
    }
}
