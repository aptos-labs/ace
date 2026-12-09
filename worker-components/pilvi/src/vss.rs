// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Π_LA hash-commitment VSS (`ace::pq_vss`): dealer, recipient verification, reveal-path call
//! arguments and the point-to-point plaintext (SPEC.md §11).
//!
//! **The Move modules `ace::pq_vss` and `ace::pq_rq` are normative** for everything the chain
//! checks: element encoding, leaves, commitments, the Fiat–Shamir challenge, the z layout,
//! `z_hash` and the reveal argument layout. This module reproduces them bit for bit. The
//! dealer's randomness derivation and the point-to-point plaintext are off-chain conventions
//! frozen by SPEC.md §11.
//!
//! Two modes, matching `pq_vss::new_session` and `pq_vss::new_dual_session`:
//! - [`VssParams::Single`] (DKG): 49 secret polynomials f^(m) of degree ≤ t−1 toward n holders;
//! - [`VssParams::Dual`] (DKR Option C): a [`DualPolynomial`] (a toward the n old holders, b
//!   toward the n' new holders, shared constant), positions `0..n` old then `n..n+n'` new.
//!
//! All ring elements on this API are in the on-chain `pq_rq` form: `Vec<u64>` of 1280 limbs,
//! coefficient (not NTT) domain, coefficient j in limbs `[5j, 5j+5)` little-endian, canonical.
//! Verified shares come back as pilvi [`Share`]s (NTT domain), ready for [`crate::aggregate`],
//! [`crate::masked_opening`] and [`crate::par_eval`].

use crate::dkr::DualPolynomial;
use crate::field::{lt_limbs, Fq, Limbs, LIMBS, Q};
use crate::hash::UniformSampler;
use crate::prf::Share;
use crate::ring::{ctx, Poly, PHI, ZERO_POLY};
use crate::sharing::{ct_eq_polys, sample_polys, zeroize_polys};
use crate::{threshold, Error, MAX_N, RANK};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// ── Constants shared with Move (`ace::pq_vss`, `ace::pq_rq`) ─────────────────────────────────

/// `pq_vss::DOMAIN_COMMIT`.
pub const DOMAIN_COMMIT: &[u8] = b"ACE-PQVSS-v1/commit";
/// `pq_vss::DOMAIN_CHALLENGE` (single-mode Fiat–Shamir seed).
pub const DOMAIN_CHALLENGE: &[u8] = b"ACE-PQVSS-v1/challenge";
/// `pq_vss::DOMAIN_DUAL_CHALLENGE` (dual-mode Fiat–Shamir seed).
pub const DOMAIN_DUAL_CHALLENGE: &[u8] = b"ACE-PQVSS-v1/dual-challenge";
/// `pq_vss::DOMAIN_Z_HASH`.
pub const DOMAIN_Z_HASH: &[u8] = b"ACE-PQVSS-v1/z-hash";
/// `pq_vss::MIN_COMMITTEE_SIZE` (the maximum is [`MAX_N`] = 20).
pub const MIN_COMMITTEE_SIZE: usize = 4;
/// `pq_vss::OPENING_ELEMENTS`: e_0..e_48 (the secret vector) and e_49 (the Π_LA mask r).
pub const OPENING_ELEMENTS: usize = RANK + 1;
/// `pq_rq::ELEMENT_LIMBS`: u64 limbs per R_q element.
pub const ELEMENT_LIMBS: usize = PHI * LIMBS;
/// BCS size of one element: ULEB128(1280) = `80 0a` plus 10,240 bytes.
pub const ELEMENT_BCS_LEN: usize = 2 + 8 * ELEMENT_LIMBS;
/// `pq_vss::MAX_ELEMENTS_PER_TX`: elements per `on_dealer_upload_z` / `on_dealer_reveal` call.
pub const MAX_ELEMENTS_PER_TX: usize = 5;
/// `pq_vss::SALT_BYTES`.
pub const SALT_BYTES: usize = 32;
/// Move entry function taking [`Dealing::commit_args`].
pub const ENTRY_COMMIT: &str = "on_dealer_commit";
/// Move entry function taking [`ZUploadCall::bcs_args`].
pub const ENTRY_UPLOAD_Z: &str = "on_dealer_upload_z";
/// Move entry function taking [`RevealCall::bcs_args`].
pub const ENTRY_REVEAL: &str = "on_dealer_reveal";

// ── Off-chain conventions (SPEC.md §11) ──────────────────────────────────────────────────────

/// Version byte of the point-to-point plaintext ([`Plaintext`]).
pub const PLAINTEXT_VERSION: u8 = 0x01;
/// Bytes of the X-Wing `eseed` returned by [`Dealing::xwing_eseed`].
pub const XWING_ESEED_BYTES: usize = 64;
/// Dealer-local derivations from the dealing seed (SPEC.md §11.3).
const DEAL_POLY_DST: &[u8] = b"ACE-PQVSS-v1/deal/poly";
const DEAL_MASK_DST: &[u8] = b"ACE-PQVSS-v1/deal/mask";
const DEAL_SALT_DST: &[u8] = b"ACE-PQVSS-v1/deal/salt";
const DEAL_ESEED_DST: &[u8] = b"ACE-PQVSS-v1/deal/xwing-eseed";

const MODE_SINGLE: u8 = 0x00;
const MODE_DUAL: u8 = 0x01;
/// Fixed plaintext prefix: version, mode, session, position, n, t, n', t', salt.
const PLAINTEXT_FIXED_LEN: usize = 1 + 1 + 32 + 8 * 5 + SALT_BYTES;

/// A ring element in the on-chain `pq_rq` form (1280 little-endian u64 limbs, coefficient
/// domain, canonical).
pub type RqElement = Vec<u64>;

// ── Parameters ───────────────────────────────────────────────────────────────────────────────

/// Session layout, as created by `pq_vss::new_session` / `new_dual_session`. Committee sizes
/// are in 4..=20 and every threshold is derived, t = ⌊(n−1)/3⌋ + 1 (checked by
/// [`VssParams::validate`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VssParams {
    /// One committee of n holders (DKG). Positions `0..n`.
    Single { n: usize, t: usize },
    /// Old committee (n, t) and new committee (n', t') (DKR Option C). Old holder i is
    /// position i, new holder k is position n + k.
    Dual {
        n: usize,
        t: usize,
        n_new: usize,
        t_new: usize,
    },
}

/// Which committee a position belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Segment {
    /// A single-mode position: the share is an f_j(β_k) contribution to s_k.
    Single,
    /// Old segment of a dual session: the share is a_j(β_i).
    Old,
    /// New segment of a dual session: the share is b_j(β_k).
    New,
}

fn check_segment(n: usize, t: usize) -> Result<(), Error> {
    if !(MIN_COMMITTEE_SIZE..=MAX_N).contains(&n) {
        return Err(Error::InvalidParameters(
            "pq_vss committee size must be in 4..=20",
        ));
    }
    if t != threshold(n) {
        return Err(Error::InvalidParameters(
            "pq_vss threshold must be floor((n-1)/3) + 1",
        ));
    }
    Ok(())
}

impl VssParams {
    /// Single mode with the derived threshold.
    pub fn single(n: usize) -> Result<Self, Error> {
        let p = VssParams::Single { n, t: threshold(n) };
        p.validate()?;
        Ok(p)
    }

    /// Dual mode with both thresholds derived.
    pub fn dual(n: usize, n_new: usize) -> Result<Self, Error> {
        let p = VssParams::Dual {
            n,
            t: threshold(n),
            n_new,
            t_new: threshold(n_new),
        };
        p.validate()?;
        Ok(p)
    }

    /// Committee sizes in 4..=20 and derived thresholds, as `pq_vss` enforces.
    pub fn validate(&self) -> Result<(), Error> {
        match *self {
            VssParams::Single { n, t } => check_segment(n, t),
            VssParams::Dual { n, t, n_new, t_new } => {
                check_segment(n, t)?;
                check_segment(n_new, t_new)
            }
        }
    }

    /// n (single) or n + n' (dual).
    pub fn num_positions(&self) -> usize {
        match *self {
            VssParams::Single { n, .. } => n,
            VssParams::Dual { n, n_new, .. } => n + n_new,
        }
    }

    /// Number of z elements: t (single) or t + t' − 1 (dual).
    pub fn z_len(&self) -> usize {
        match *self {
            VssParams::Single { t, .. } => t,
            VssParams::Dual { t, t_new, .. } => t + t_new - 1,
        }
    }

    /// The segment of a global position and its index within that committee (whose
    /// evaluation point is β_index = X^{16·index}).
    pub fn locate(&self, position: usize) -> Result<(Segment, u8), Error> {
        let bad = || Error::InvalidIndex(position.min(u8::MAX as usize) as u8);
        match *self {
            VssParams::Single { n, .. } if position < n => Ok((Segment::Single, position as u8)),
            VssParams::Dual { n, .. } if position < n => Ok((Segment::Old, position as u8)),
            VssParams::Dual { n, n_new, .. } if position < n + n_new => {
                Ok((Segment::New, (position - n) as u8))
            }
            _ => Err(bad()),
        }
    }

    /// Indices into the coefficient list / z of the polynomial evaluated by a segment
    /// (`pq_vss::eval_dual_z`): `0..t`, or `[0, t, …, t+t'−2]` for the new segment.
    fn columns(&self, seg: Segment) -> Vec<usize> {
        match (*self, seg) {
            (VssParams::Single { t, .. }, _) | (VssParams::Dual { t, .. }, Segment::Old) => {
                (0..t).collect()
            }
            (VssParams::Dual { t, t_new, .. }, _) => {
                core::iter::once(0).chain(t..t + t_new - 1).collect()
            }
        }
    }

    /// (t, t') of the underlying [`DualPolynomial`]; single mode is t' = 1 (no b part).
    fn poly_thresholds(&self) -> (usize, usize) {
        match *self {
            VssParams::Single { t, .. } => (t, 1),
            VssParams::Dual { t, t_new, .. } => (t, t_new),
        }
    }
}

// ── Openings ─────────────────────────────────────────────────────────────────────────────────

/// The opening for one position: e_0..e_48 = f^(1..49)(β), e_49 = r(β) (`pq_rq` form) and the
/// salt γ_p. Secret until revealed. Zeroized on drop.
#[derive(Clone)]
pub struct Opening {
    pub salt: [u8; SALT_BYTES],
    pub elements: Vec<RqElement>,
}

impl Zeroize for Opening {
    fn zeroize(&mut self) {
        self.salt.zeroize();
        for e in self.elements.iter_mut() {
            e.zeroize();
        }
    }
}
impl Drop for Opening {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for Opening {}

impl core::fmt::Debug for Opening {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Opening {{ {} elements: <redacted> }}",
            self.elements.len()
        )
    }
}

// ── Element / BCS helpers ────────────────────────────────────────────────────────────────────

fn uleb128(mut x: usize, out: &mut Vec<u8>) {
    loop {
        let b = (x & 0x7f) as u8;
        x >>= 7;
        if x == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// Raw little-endian bytes of the limbs (no length prefix).
fn put_limbs(e: &[u64], out: &mut Vec<u8>) {
    for l in e {
        out.extend_from_slice(&l.to_le_bytes());
    }
}

/// BCS(`vector<u64>`) of one element.
fn put_element_bcs(e: &[u64], out: &mut Vec<u8>) {
    uleb128(e.len(), out);
    put_limbs(e, out);
}

/// BCS(`vector<vector<u64>>`).
fn put_elements_bcs(v: &[RqElement], out: &mut Vec<u8>) {
    uleb128(v.len(), out);
    for e in v {
        put_element_bcs(e, out);
    }
}

fn bcs_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() + 2);
    uleb128(b.len(), &mut out);
    out.extend_from_slice(b);
    out
}

/// leaf_m = SHA3-256(BCS(e_m)).
fn leaf(e: &[u64]) -> [u8; 32] {
    let mut buf = Zeroizing::new(Vec::with_capacity(ELEMENT_BCS_LEN));
    put_element_bcs(e, &mut buf);
    Sha3_256::digest(&buf[..]).into()
}

/// Montgomery-form polynomial → canonical `pq_rq` limbs.
fn to_element(p: &Poly) -> RqElement {
    let mut out = Vec::with_capacity(ELEMENT_LIMBS);
    for x in p.iter() {
        out.extend_from_slice(&x.to_canonical());
    }
    out
}

/// `pq_rq` limbs → Montgomery-form polynomial; rejects a wrong length or a coefficient ≥ q
/// (`pq_rq::assert_canonical`). Constant-time in the values.
fn from_element(e: &[u64]) -> Result<Poly, Error> {
    if e.len() != ELEMENT_LIMBS {
        return Err(Error::Malformed("R_q element must have 1280 limbs"));
    }
    let mut ok = subtle::Choice::from(1u8);
    let mut p = ZERO_POLY;
    for (j, x) in p.iter_mut().enumerate() {
        let mut c: Limbs = [0; LIMBS];
        c.copy_from_slice(&e[LIMBS * j..LIMBS * (j + 1)]);
        ok &= lt_limbs(&c, &Q);
        *x = Fq::from_canonical(&c);
        c.zeroize();
    }
    if bool::from(ok) {
        Ok(p)
    } else {
        p.zeroize();
        Err(Error::Malformed("non-canonical R_q element"))
    }
}

/// out += X^shift · src in Z_q[X]/(X^256 + 1), shift taken mod 512 (`pq_rq::add_rotated`).
/// Branches only on public indices.
fn add_rotated(out: &mut Poly, src: &Poly, shift: usize) {
    let mut shift = shift % (2 * PHI);
    let negate_all = shift >= PHI;
    if negate_all {
        shift -= PHI;
    }
    for (j, s) in src.iter().enumerate() {
        let mut dst = j + shift;
        let wrapped = dst >= PHI;
        if wrapped {
            dst -= PHI;
        }
        out[dst] = if negate_all != wrapped {
            out[dst].sub(s)
        } else {
            out[dst].add(s)
        };
    }
}

/// P(β_i) for P with the given coefficients (lowest degree first), β_i = X^{16 i}
/// (`pq_rq::eval_at_root`).
fn eval_at_root(coeffs: &[&Poly], i: usize) -> Poly {
    let mut out = ZERO_POLY;
    for (l, c) in coeffs.iter().enumerate() {
        add_rotated(&mut out, c, 16 * i * l);
    }
    out
}

/// d_m as a field element (Montgomery form). d_m < 2^256 < q, so it is canonical.
fn scalar_to_fq(d: &[u8; 32]) -> Fq {
    let mut l: Limbs = [0; LIMBS];
    for (i, w) in d.as_chunks::<8>().0.iter().enumerate() {
        l[i] = u64::from_le_bytes(*w);
    }
    Fq::from_canonical(&l)
}

// ── Hashes fixed by Move ─────────────────────────────────────────────────────────────────────

/// c_p = SHA3-256("ACE-PQVSS-v1/commit" ‖ session ‖ u64 p ‖ γ_p ‖ leaf_0 ‖ … ‖ leaf_49)
/// (`pq_vss::commitment_for_testing`; p is the global position).
pub fn commitment(session: &[u8; 32], position: u64, opening: &Opening) -> Result<[u8; 32], Error> {
    if opening.elements.len() != OPENING_ELEMENTS {
        return Err(Error::Malformed("an opening has 50 elements"));
    }
    if opening.elements.iter().any(|e| e.len() != ELEMENT_LIMBS) {
        return Err(Error::Malformed("R_q element must have 1280 limbs"));
    }
    Ok(commitment_unchecked(session, position, opening))
}

fn commitment_unchecked(session: &[u8; 32], position: u64, opening: &Opening) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, DOMAIN_COMMIT);
    Digest::update(&mut h, session);
    Digest::update(&mut h, position.to_le_bytes());
    Digest::update(&mut h, opening.salt);
    for e in &opening.elements {
        Digest::update(&mut h, leaf(e));
    }
    h.finalize().into()
}

/// The Fiat–Shamir seed `on_dealer_commit` stores (`pq_vss::compute_challenge_seed` /
/// `compute_dual_challenge_seed`).
pub fn challenge_seed(
    session: &[u8; 32],
    params: &VssParams,
    commitments: &[[u8; 32]],
) -> Result<[u8; 32], Error> {
    params.validate()?;
    if commitments.len() != params.num_positions() {
        return Err(Error::InvalidParameters(
            "one commitment per position is required",
        ));
    }
    Ok(challenge_seed_unchecked(session, params, commitments))
}

fn challenge_seed_unchecked(
    session: &[u8; 32],
    params: &VssParams,
    commitments: &[[u8; 32]],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    match *params {
        VssParams::Single { .. } => {
            Digest::update(&mut h, DOMAIN_CHALLENGE);
            Digest::update(&mut h, session);
        }
        VssParams::Dual { n, t, n_new, t_new } => {
            Digest::update(&mut h, DOMAIN_DUAL_CHALLENGE);
            Digest::update(&mut h, session);
            for v in [n, n_new, t, t_new] {
                Digest::update(&mut h, (v as u64).to_le_bytes());
            }
        }
    }
    for c in commitments {
        Digest::update(&mut h, c);
    }
    h.finalize().into()
}

/// d_0..d_49 as 32-byte little-endian u256 (`pq_vss::challenge_scalars`):
/// d_m = SHA3-256(seed ‖ u64 m) for m < 49, d_49 = 1.
pub fn challenge_scalars(seed: &[u8; 32]) -> Vec<[u8; 32]> {
    let mut out: Vec<[u8; 32]> = (0..RANK as u64)
        .map(|m| {
            let mut h = Sha3_256::new();
            Digest::update(&mut h, seed);
            Digest::update(&mut h, m.to_le_bytes());
            h.finalize().into()
        })
        .collect();
    let mut one = [0u8; 32];
    one[0] = 1;
    out.push(one);
    out
}

/// z_hash = SHA3-256("ACE-PQVSS-v1/z-hash" ‖ session ‖ BCS(z)) (`pq_vss::compute_z_hash`).
pub fn z_hash(session: &[u8; 32], z: &[RqElement]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 + 32 + 1 + z.len() * ELEMENT_BCS_LEN);
    buf.extend_from_slice(DOMAIN_Z_HASH);
    buf.extend_from_slice(session);
    put_elements_bcs(z, &mut buf);
    Sha3_256::digest(&buf).into()
}

// ── Dealer ───────────────────────────────────────────────────────────────────────────────────

fn derive32(dst: &[u8], seed: &[u8; 32], session: &[u8; 32], position: Option<u64>) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, dst);
    Digest::update(&mut h, seed);
    Digest::update(&mut h, session);
    if let Some(p) = position {
        Digest::update(&mut h, p.to_le_bytes());
    }
    h.finalize().into()
}

/// One dealer's complete `pq_vss` dealing, deterministic from (dealing seed, session).
///
/// Holds every opening (secret) and the public values for `on_dealer_commit` (commitments,
/// `z_hash`) and for the reveal path (z). The seed and the openings are zeroized on drop
/// (each [`Opening`] zeroizes itself). Regenerating from the same seed and
/// session gives a byte-identical dealing, so a restarted dealer can resume.
pub struct Dealing {
    params: VssParams,
    session: [u8; 32],
    seed: Zeroizing<[u8; 32]>,
    openings: Vec<Opening>,
    commitments: Vec<[u8; 32]>,
    z: Vec<RqElement>,
    z_hash: [u8; 32],
    challenge_seed: [u8; 32],
    challenge_scalars: Vec<[u8; 32]>,
}

impl core::fmt::Debug for Dealing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Dealing {{ params: {:?}, session: {:02x?}, openings: <redacted> }}",
            self.params, self.session
        )
    }
}

impl Dealing {
    /// Single-mode dealing (`pq_vss::new_session`, used by `pq_dkg`) toward n holders with
    /// threshold t (must be the derived t). The constant term f(0) is uniform, or `constant`'s
    /// value if given (its index is ignored).
    pub fn single(
        seed: &[u8; 32],
        session: &[u8; 32],
        n: usize,
        t: usize,
        constant: Option<&Share>,
    ) -> Result<Self, Error> {
        Self::deal(seed, session, VssParams::Single { n, t }, constant)
    }

    /// Dual-mode dealing (`pq_vss::new_dual_session`, used by `pq_dkr`): a fresh
    /// [`DualPolynomial`] toward the old (n, t) and new (n', t') committees.
    pub fn dual(
        seed: &[u8; 32],
        session: &[u8; 32],
        n: usize,
        t: usize,
        n_new: usize,
        t_new: usize,
    ) -> Result<Self, Error> {
        Self::deal(seed, session, VssParams::Dual { n, t, n_new, t_new }, None)
    }

    /// Either mode (SPEC.md §11.3). `constant` overrides the shared constant term.
    pub fn deal(
        seed: &[u8; 32],
        session: &[u8; 32],
        params: VssParams,
        constant: Option<&Share>,
    ) -> Result<Self, Error> {
        params.validate()?;
        if let Some(c) = constant {
            if c.s.len() != RANK {
                return Err(Error::InvalidParameters("constant must have rank 49"));
            }
        }
        let l_len = params.z_len();

        // Secret coefficients [c_0, a_1.., b_1..] (single: [c_0, a_1..a_{t−1}]), coefficient
        // domain, Montgomery form. secret[l][m] is ring element m of coefficient l.
        let poly_seed = Zeroizing::new(derive32(DEAL_POLY_DST, seed, session, None));
        let (t_a, t_b) = params.poly_thresholds();
        let mut poly = DualPolynomial::from_seed(&poly_seed[..], t_a, t_b)?;
        if let Some(c) = constant {
            poly.set_constant(&c.s);
        }
        let mut secret = poly.coefficient_domain();
        drop(poly);

        // Π_LA mask r: one R_q element per coefficient, sampled in the coefficient domain.
        let mut msg = Zeroizing::new([0u8; 64]);
        msg[..32].copy_from_slice(seed);
        msg[32..].copy_from_slice(session);
        let mut sampler = UniformSampler::new(DEAL_MASK_DST, &msg[..]);
        let mut mask = sample_polys(l_len, &mut || sampler.next());

        let n_pos = params.num_positions();
        let mut openings = Vec::with_capacity(n_pos);
        let mut commitments = Vec::with_capacity(n_pos);
        for p in 0..n_pos {
            let (seg, idx) = params.locate(p)?;
            let cols = params.columns(seg);
            let eval = |coeffs: Vec<&Poly>| {
                let mut e = eval_at_root(&coeffs, idx as usize);
                let out = to_element(&e);
                e.zeroize();
                out
            };
            // e_0..e_48 from the secret, e_49 from the mask.
            let mut elements: Vec<RqElement> = (0..RANK)
                .map(|m| eval(cols.iter().map(|&l| &secret[l][m]).collect()))
                .collect();
            elements.push(eval(cols.iter().map(|&l| &mask[l]).collect()));
            let opening = Opening {
                salt: derive32(DEAL_SALT_DST, seed, session, Some(p as u64)),
                elements,
            };
            commitments.push(commitment_unchecked(session, p as u64, &opening));
            openings.push(opening);
        }

        let challenge_seed = challenge_seed_unchecked(session, &params, &commitments);
        let challenge_scalars = challenge_scalars(&challenge_seed);
        let d: Vec<Fq> = challenge_scalars[..RANK].iter().map(scalar_to_fq).collect();
        // z_l = r_l + Σ_{m<49} d_m f^(m+1)_l, coefficient by coefficient.
        let z: Vec<RqElement> = (0..l_len)
            .map(|l| {
                let mut acc = mask[l];
                for (m, dm) in d.iter().enumerate() {
                    for (a, f) in acc.iter_mut().zip(secret[l][m].iter()) {
                        *a = a.add(&f.mul(dm));
                    }
                }
                to_element(&acc)
            })
            .collect();
        let z_hash = z_hash(session, &z);

        for c in secret.iter_mut() {
            zeroize_polys(c);
        }
        zeroize_polys(&mut mask);

        Ok(Dealing {
            params,
            session: *session,
            seed: Zeroizing::new(*seed),
            openings,
            commitments,
            z,
            z_hash,
            challenge_seed,
            challenge_scalars,
        })
    }

    pub fn params(&self) -> VssParams {
        self.params
    }

    pub fn session(&self) -> &[u8; 32] {
        &self.session
    }

    /// c_0..c_{N−1}, one per global position (the `commitments` of `on_dealer_commit`).
    pub fn commitments(&self) -> &[[u8; 32]] {
        &self.commitments
    }

    /// The public Π_LA polynomial z (`pq_rq` form), z_0 first; dual layout
    /// `[z_0, za_1..za_{t−1}, zb_1..zb_{t'−1}]`.
    pub fn z(&self) -> &[RqElement] {
        &self.z
    }

    /// The `z_hash` of `on_dealer_commit`.
    pub fn z_hash(&self) -> &[u8; 32] {
        &self.z_hash
    }

    /// The Fiat–Shamir seed the chain will store at commit.
    pub fn challenge_seed(&self) -> &[u8; 32] {
        &self.challenge_seed
    }

    /// d_0..d_49 (32-byte little-endian u256; d_49 = 1), as `pq_vss::challenge_scalars`.
    pub fn challenge_scalars(&self) -> &[[u8; 32]] {
        &self.challenge_scalars
    }

    /// The opening of a global position.
    pub fn opening(&self, position: usize) -> Result<&Opening, Error> {
        self.params.locate(position)?;
        Ok(&self.openings[position])
    }

    /// The point-to-point plaintext for a global position (SPEC.md §11.5): what the dealer
    /// encrypts to that position's holder. Secret.
    pub fn plaintext(&self, position: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        let opening = self.opening(position)?;
        Ok(encode_plaintext(
            &self.session,
            &self.params,
            position,
            opening,
            &self.z,
        ))
    }

    /// A 64-byte X-Wing `eseed` for encrypting to a global position (SPEC.md §11.3), derived
    /// from the dealing seed with its own domain, so it never collides with the dealing's
    /// other randomness.
    pub fn xwing_eseed(
        &self,
        position: usize,
    ) -> Result<Zeroizing<[u8; XWING_ESEED_BYTES]>, Error> {
        self.params.locate(position)?;
        let mut h = Shake256::default();
        Update::update(&mut h, DEAL_ESEED_DST);
        Update::update(&mut h, &self.seed[..]);
        Update::update(&mut h, &self.session);
        Update::update(&mut h, &(position as u64).to_le_bytes());
        let mut out = Zeroizing::new([0u8; XWING_ESEED_BYTES]);
        h.finalize_xof().read(&mut out[..]);
        Ok(out)
    }

    /// BCS arguments of `on_dealer_commit(dealer, session_addr, commitments, ct_digests,
    /// z_hash)` after the signer: `[session_addr, commitments, ct_digests, z_hash]`.
    /// `ct_digests[p]` = SHA3-256(BCS(`pke::Ciphertext`)) of the ciphertext sent to position p.
    pub fn commit_args(&self, ct_digests: &[[u8; 32]]) -> Result<Vec<Vec<u8>>, Error> {
        if ct_digests.len() != self.commitments.len() {
            return Err(Error::InvalidParameters(
                "one ciphertext digest per position is required",
            ));
        }
        let vec_of_digests = |v: &[[u8; 32]]| {
            let mut out = Vec::with_capacity(1 + 33 * v.len());
            uleb128(v.len(), &mut out);
            for d in v {
                out.extend_from_slice(&bcs_bytes(d));
            }
            out
        };
        Ok(vec![
            self.session.to_vec(),
            vec_of_digests(&self.commitments),
            vec_of_digests(ct_digests),
            bcs_bytes(&self.z_hash),
        ])
    }

    /// The `on_dealer_upload_z` calls of the reveal path: z in order, at most
    /// [`MAX_ELEMENTS_PER_TX`] elements per call.
    pub fn z_upload_calls(&self) -> Vec<ZUploadCall> {
        self.z
            .chunks(MAX_ELEMENTS_PER_TX)
            .enumerate()
            .map(|(c, chunk)| ZUploadCall {
                session: self.session,
                element_start: (c * MAX_ELEMENTS_PER_TX) as u64,
                elements: chunk.to_vec(),
            })
            .collect()
    }

    /// The `on_dealer_reveal` calls that publicly reveal one position's opening: elements in
    /// order, at most [`MAX_ELEMENTS_PER_TX`] per call, the salt only on the first call.
    /// Allowed on chain only after every z chunk is uploaded.
    pub fn reveal_calls(&self, position: usize) -> Result<Vec<RevealCall>, Error> {
        let opening = self.opening(position)?;
        Ok(opening
            .elements
            .chunks(MAX_ELEMENTS_PER_TX)
            .enumerate()
            .map(|(c, chunk)| RevealCall {
                session: self.session,
                position: position as u64,
                element_start: (c * MAX_ELEMENTS_PER_TX) as u64,
                salt: if c == 0 {
                    opening.salt.to_vec()
                } else {
                    Vec::new()
                },
                elements: chunk.to_vec(),
            })
            .collect())
    }
}

/// Arguments of one `on_dealer_upload_z(dealer, session_addr, element_start, elements)` call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZUploadCall {
    pub session: [u8; 32],
    pub element_start: u64,
    pub elements: Vec<RqElement>,
}

impl ZUploadCall {
    /// BCS-encoded arguments after the signer: `[session_addr, element_start, elements]`.
    pub fn bcs_args(&self) -> Vec<Vec<u8>> {
        let mut elems = Vec::with_capacity(1 + self.elements.len() * ELEMENT_BCS_LEN);
        put_elements_bcs(&self.elements, &mut elems);
        vec![
            self.session.to_vec(),
            self.element_start.to_le_bytes().to_vec(),
            elems,
        ]
    }
}

/// Arguments of one `on_dealer_reveal(dealer, session_addr, recipient_idx, element_start,
/// salt, elements)` call (`recipient_idx` is the global position). Secret until submitted;
/// zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct RevealCall {
    pub session: [u8; 32],
    pub position: u64,
    pub element_start: u64,
    /// γ_p on the call with `element_start == 0`, empty otherwise.
    pub salt: Vec<u8>,
    pub elements: Vec<RqElement>,
}

impl RevealCall {
    /// BCS-encoded arguments after the signer:
    /// `[session_addr, recipient_idx, element_start, salt, elements]`.
    pub fn bcs_args(&self) -> Vec<Vec<u8>> {
        let mut elems = Vec::with_capacity(1 + self.elements.len() * ELEMENT_BCS_LEN);
        put_elements_bcs(&self.elements, &mut elems);
        vec![
            self.session.to_vec(),
            self.position.to_le_bytes().to_vec(),
            self.element_start.to_le_bytes().to_vec(),
            bcs_bytes(&self.salt),
            elems,
        ]
    }
}

impl Zeroize for RevealCall {
    fn zeroize(&mut self) {
        self.salt.zeroize();
        for e in self.elements.iter_mut() {
            e.zeroize();
        }
    }
}
impl Drop for RevealCall {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl core::fmt::Debug for RevealCall {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "RevealCall {{ position: {}, element_start: {}, {} elements: <redacted> }}",
            self.position,
            self.element_start,
            self.elements.len()
        )
    }
}

// ── Point-to-point plaintext ─────────────────────────────────────────────────────────────────

/// A decoded point-to-point plaintext (SPEC.md §11.5): what a dealer encrypts to one position.
/// Decoding checks the structure only; [`verify_plaintext`] / [`verify_opening`] check
/// canonicality, `z_hash`, the commitment and the relation.
#[derive(Clone, Debug)]
pub struct Plaintext {
    pub session: [u8; 32],
    pub params: VssParams,
    pub position: usize,
    pub opening: Opening,
    pub z: Vec<RqElement>,
}

impl Plaintext {
    /// The frozen byte layout (secret: zeroized on drop).
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.params.validate()?;
        self.params.locate(self.position)?;
        if self.opening.elements.len() != OPENING_ELEMENTS
            || self.z.len() != self.params.z_len()
            || self
                .opening
                .elements
                .iter()
                .chain(&self.z)
                .any(|e| e.len() != ELEMENT_LIMBS)
        {
            return Err(Error::Malformed("wrong number or size of elements"));
        }
        Ok(encode_plaintext(
            &self.session,
            &self.params,
            self.position,
            &self.opening,
            &self.z,
        ))
    }

    /// Strict inverse of [`Plaintext::to_bytes`] (structure only, see the type docs).
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        decode_plaintext(b)
    }
}

/// Exact plaintext length for a session layout.
pub fn plaintext_len(params: &VssParams) -> usize {
    PLAINTEXT_FIXED_LEN + 2 + (OPENING_ELEMENTS + params.z_len()) * ELEMENT_BCS_LEN
}

fn encode_plaintext(
    session: &[u8; 32],
    params: &VssParams,
    position: usize,
    opening: &Opening,
    z: &[RqElement],
) -> Zeroizing<Vec<u8>> {
    let (mode, n, t, n_new, t_new) = match *params {
        VssParams::Single { n, t } => (MODE_SINGLE, n, t, 0, 0),
        VssParams::Dual { n, t, n_new, t_new } => (MODE_DUAL, n, t, n_new, t_new),
    };
    let mut out = Zeroizing::new(Vec::with_capacity(plaintext_len(params)));
    out.push(PLAINTEXT_VERSION);
    out.push(mode);
    out.extend_from_slice(session);
    for v in [position, n, t, n_new, t_new] {
        out.extend_from_slice(&(v as u64).to_le_bytes());
    }
    out.extend_from_slice(&opening.salt);
    put_elements_bcs(&opening.elements, &mut out);
    put_elements_bcs(z, &mut out);
    debug_assert_eq!(out.len(), plaintext_len(params));
    out
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.b.len() < n {
            return Err(Error::Malformed("plaintext truncated"));
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u64_usize(&mut self) -> Result<usize, Error> {
        let v = u64::from_le_bytes(self.take(8)?.try_into().unwrap());
        usize::try_from(v).map_err(|_| Error::Malformed("plaintext field out of range"))
    }

    fn arr32(&mut self) -> Result<[u8; 32], Error> {
        Ok(self.take(32)?.try_into().unwrap())
    }

    /// BCS `vector<vector<u64>>` with exactly `count` elements of 1280 limbs each.
    fn elements(&mut self, count: usize) -> Result<Vec<RqElement>, Error> {
        let mut len = Vec::new();
        uleb128(count, &mut len);
        if self.take(len.len())? != &len[..] {
            return Err(Error::Malformed("plaintext: wrong element count"));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if self.take(2)? != [0x80, 0x0a] {
                return Err(Error::Malformed("plaintext: element must have 1280 limbs"));
            }
            let raw = self.take(8 * ELEMENT_LIMBS)?;
            out.push(
                raw.as_chunks::<8>()
                    .0
                    .iter()
                    .map(|w| u64::from_le_bytes(*w))
                    .collect(),
            );
        }
        Ok(out)
    }
}

fn decode_plaintext(b: &[u8]) -> Result<Plaintext, Error> {
    let mut r = Reader { b };
    let version = r.u8()?;
    if version != PLAINTEXT_VERSION {
        return Err(Error::UnsupportedVersion(version));
    }
    let mode = r.u8()?;
    let session = r.arr32()?;
    let position = r.u64_usize()?;
    let n = r.u64_usize()?;
    let t = r.u64_usize()?;
    let n_new = r.u64_usize()?;
    let t_new = r.u64_usize()?;
    let params = match mode {
        MODE_SINGLE if n_new == 0 && t_new == 0 => VssParams::Single { n, t },
        MODE_SINGLE => return Err(Error::Malformed("single-mode plaintext with n', t' ≠ 0")),
        MODE_DUAL => VssParams::Dual { n, t, n_new, t_new },
        _ => return Err(Error::Malformed("unknown plaintext mode")),
    };
    params.validate()?;
    params.locate(position)?;
    let salt = r.arr32()?;
    let elements = r.elements(OPENING_ELEMENTS)?;
    let opening = Opening { salt, elements };
    let z = r.elements(params.z_len())?;
    if !r.b.is_empty() {
        return Err(Error::Malformed("trailing bytes after plaintext"));
    }
    Ok(Plaintext {
        session,
        params,
        position,
        opening,
        z,
    })
}

// ── Recipient ────────────────────────────────────────────────────────────────────────────────

/// A verified share from one dealing, in pilvi's representation.
///
/// `share.index()` is the index within the segment's committee: k for [`Segment::Single`]
/// (an f_j(β_k) contribution: s_k = Σ_{j∈Q} of these, see [`crate::aggregate`]), i for
/// [`Segment::Old`] (a_j(β_i)) and k for [`Segment::New`] (b_j(β_k)).
#[derive(Clone)]
pub struct ReceivedShare {
    pub segment: Segment,
    pub share: Share,
}

impl core::fmt::Debug for ReceivedShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ReceivedShare {{ segment: {:?}, index: {}, share: <redacted> }}",
            self.segment,
            self.share.index()
        )
    }
}

/// The recipient's check before it ACKs (what the chain checks on reveal, plus `z_hash`):
/// 1. z has the session's length, every element is canonical, and it hashes to `z_hash`;
/// 2. the opening hashes to `commitments[position]`;
/// 3. e_49 + Σ_{m<49} d_m e_m = P(β), with d_m from the commitments and P the position's
///    segment polynomial of z.
///
/// `commitments` and `z_hash` are the on-chain values; z comes from the plaintext or, on the
/// reveal path, from `get_z_element`. On success returns e_0..e_48 as a pilvi [`Share`].
pub fn verify_opening(
    session: &[u8; 32],
    params: &VssParams,
    commitments: &[[u8; 32]],
    z_hash_onchain: &[u8; 32],
    z: &[RqElement],
    position: usize,
    opening: &Opening,
) -> Result<ReceivedShare, Error> {
    params.validate()?;
    if commitments.len() != params.num_positions() {
        return Err(Error::InvalidParameters(
            "one commitment per position is required",
        ));
    }
    let (segment, idx) = params.locate(position)?;
    if z.len() != params.z_len() {
        return Err(Error::Malformed("z has the wrong number of elements"));
    }
    let z_polys = z
        .iter()
        .map(|e| from_element(e))
        .collect::<Result<Vec<_>, _>>()?;
    if z_hash(session, z) != *z_hash_onchain {
        return Err(Error::ZHashMismatch);
    }

    if opening.elements.len() != OPENING_ELEMENTS {
        return Err(Error::Malformed("an opening has 50 elements"));
    }
    let mut e = Vec::with_capacity(OPENING_ELEMENTS);
    for el in &opening.elements {
        match from_element(el) {
            Ok(p) => e.push(p),
            Err(err) => {
                zeroize_polys(&mut e);
                return Err(err);
            }
        }
    }
    let result = (|| {
        if commitment_unchecked(session, position as u64, opening) != commitments[position] {
            return Err(Error::CommitmentMismatch);
        }
        let seed = challenge_seed_unchecked(session, params, commitments);
        let d: Vec<Fq> = challenge_scalars(&seed)[..RANK]
            .iter()
            .map(scalar_to_fq)
            .collect();
        let mut acc = e[RANK];
        for (em, dm) in e[..RANK].iter().zip(&d) {
            for (a, x) in acc.iter_mut().zip(em.iter()) {
                *a = a.add(&x.mul(dm));
            }
        }
        let cols: Vec<&Poly> = params
            .columns(segment)
            .into_iter()
            .map(|l| &z_polys[l])
            .collect();
        let expected = eval_at_root(&cols, idx as usize);
        let ok = ct_eq_polys(&[acc], &[expected]);
        acc.zeroize();
        if !ok {
            return Err(Error::RelationMismatch);
        }
        let c = ctx();
        let s = e[..RANK]
            .iter()
            .map(|p| {
                let mut p = *p;
                c.ntt(&mut p);
                p
            })
            .collect();
        Ok(ReceivedShare {
            segment,
            share: Share { idx, s },
        })
    })();
    zeroize_polys(&mut e);
    result
}

/// Decodes a point-to-point plaintext, checks that it is for `session`, `params` and
/// `position`, then runs [`verify_opening`] with its opening and z.
pub fn verify_plaintext(
    session: &[u8; 32],
    params: &VssParams,
    commitments: &[[u8; 32]],
    z_hash_onchain: &[u8; 32],
    position: usize,
    plaintext: &[u8],
) -> Result<ReceivedShare, Error> {
    let pt = decode_plaintext(plaintext)?;
    if pt.session != *session || pt.params != *params || pt.position != position {
        return Err(Error::InvalidParameters(
            "plaintext is for another session, layout or position",
        ));
    }
    verify_opening(
        session,
        params,
        commitments,
        z_hash_onchain,
        &pt.z,
        position,
        &pt.opening,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `pq_rq::xorshift` / `test_element` (Move test helper).
    fn xorshift(mut x: u64) -> u64 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^ (x << 17)
    }

    fn test_element(seed: u64) -> RqElement {
        let mut x = seed;
        let mut out = Vec::with_capacity(ELEMENT_LIMBS);
        for _ in 0..PHI {
            for _ in 0..4 {
                x = xorshift(x);
                out.push(x);
            }
            x = xorshift(x);
            out.push(x % Q[4]);
        }
        out
    }

    fn coeff(e: &[u64], j: usize) -> [u64; 5] {
        e[5 * j..5 * j + 5].try_into().unwrap()
    }

    fn mul_acc(acc: &mut RqElement, elements: &[RqElement], scalars: &[[u8; 32]]) {
        let mut a = from_element(acc).unwrap();
        for (e, d) in elements.iter().zip(scalars) {
            let p = from_element(e).unwrap();
            let d = scalar_to_fq(d);
            for (x, y) in a.iter_mut().zip(p.iter()) {
                *x = x.add(&y.mul(&d));
            }
        }
        *acc = to_element(&a);
    }

    fn u256_le(hex_be: &str) -> [u8; 32] {
        let mut b = [0u8; 32];
        let digits = hex_be.trim_start_matches("0x");
        let padded = format!("{digits:0>64}");
        for i in 0..32 {
            b[31 - i] = u8::from_str_radix(&padded[2 * i..2 * i + 2], 16).unwrap();
        }
        b
    }

    // The Move-pinned known answers below are for the SPEC.md §1.1 prime;
    // `python3 scripts/vss_reference.py --move-known-answers` prints them as Move asserts.

    /// `pq_rq::test_mul_acc_known_answers`.
    #[test]
    fn move_mul_acc_known_answers() {
        let mut acc = vec![0u64; ELEMENT_LIMBS];
        mul_acc(
            &mut acc,
            &[test_element(1), test_element(2)],
            &[
                u256_le("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
                u256_le("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"),
            ],
        );
        assert_eq!(
            coeff(&acc, 0),
            [
                5871878775327886362,
                2267024716599512212,
                15253079077612836116,
                7001279656796620661,
                424291425925831016
            ]
        );
        assert_eq!(
            coeff(&acc, 255),
            [
                17489088600412585646,
                17642889289674916598,
                11875938867578923111,
                3503488621556715437,
                3016657296874868443
            ]
        );
        // `test_mul_acc_worst_case_inputs`.
        let mut acc = test_element(3);
        let qm1: RqElement = (0..PHI)
            .flat_map(|_| [Q[0] - 1, Q[1], Q[2], Q[3], Q[4]])
            .collect();
        let d = u256_le("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        mul_acc(&mut acc, &vec![qm1; 5], &[d; 5]);
        assert_eq!(
            coeff(&acc, 100),
            [
                961812835688496680,
                17233939493719730591,
                13694949179326698636,
                16481726638611013797,
                1717732860168972447
            ]
        );
    }

    /// `pq_rq::test_eval_at_root_known_answers` and `test_eval_at_root_split`.
    #[test]
    fn move_eval_at_root_known_answers() {
        let z: Vec<Poly> = (1..=3)
            .map(|s| from_element(&test_element(s)).unwrap())
            .collect();
        let refs: Vec<&Poly> = z.iter().collect();
        let e3 = to_element(&eval_at_root(&refs, 3));
        assert_eq!(
            coeff(&e3, 0),
            [
                2229356033480493685,
                437286637571424779,
                1466790831121497942,
                11901959735231992997,
                5187136334356046529
            ]
        );
        assert_eq!(
            coeff(&e3, 100),
            [
                10179832407959172493,
                7839199355171761573,
                12996805528504262719,
                5869246003208072526,
                2934763541909008605
            ]
        );
        let e17 = to_element(&eval_at_root(&refs, 17));
        assert_eq!(
            coeff(&e17, 255),
            [
                17761782808030950833,
                6500917303221886044,
                14280942492517277859,
                7022124054915561631,
                2339712942299412012
            ]
        );
        // Dual split: [c0, a1, a2, b1]; new segment of (t, t') = (3, 2) is (c0, b1).
        let zz: Vec<Poly> = (4..=7)
            .map(|s| from_element(&test_element(s)).unwrap())
            .collect();
        let p = VssParams::Dual {
            n: 7,
            t: 3,
            n_new: 4,
            t_new: 2,
        };
        assert_eq!(p.columns(Segment::Old), vec![0, 1, 2]);
        assert_eq!(p.columns(Segment::New), vec![0, 3]);
        let b: Vec<&Poly> = p.columns(Segment::New).iter().map(|&l| &zz[l]).collect();
        let direct = eval_at_root(&[&zz[0], &zz[3]], 19);
        assert_eq!(eval_at_root(&b, 19), direct);
    }

    /// `pq_vss_tests::test_z_hash_known_answer`.
    #[test]
    fn move_z_hash_known_answer() {
        let mut session = [0u8; 32];
        session[30] = 0xde;
        session[31] = 0xad;
        let h = z_hash(&session, &[test_element(1), test_element(2)]);
        assert_eq!(
            h.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "06ca272cc523e604df279a9cd7d284c9c33acf654ce37ecde04246c29517eb08"
        );
    }

    #[test]
    fn element_canonicality() {
        let mut e = test_element(9);
        assert!(from_element(&e).is_ok());
        e[5 * 7..5 * 7 + 5].copy_from_slice(&Q);
        assert_eq!(
            from_element(&e).unwrap_err(),
            Error::Malformed("non-canonical R_q element")
        );
        e.pop();
        assert!(from_element(&e).is_err());
    }

    #[test]
    fn params_validation() {
        assert_eq!(VssParams::single(4), Ok(VssParams::Single { n: 4, t: 2 }));
        assert!(VssParams::single(3).is_err());
        assert!(VssParams::single(21).is_err());
        assert!(VssParams::Single { n: 4, t: 3 }.validate().is_err());
        let d = VssParams::dual(4, 7).unwrap();
        assert_eq!(
            d,
            VssParams::Dual {
                n: 4,
                t: 2,
                n_new: 7,
                t_new: 3
            }
        );
        assert_eq!(d.num_positions(), 11);
        assert_eq!(d.z_len(), 4);
        assert_eq!(d.locate(3), Ok((Segment::Old, 3)));
        assert_eq!(d.locate(4), Ok((Segment::New, 0)));
        assert_eq!(d.locate(10), Ok((Segment::New, 6)));
        assert!(d.locate(11).is_err());
    }

    #[test]
    fn uleb() {
        let mut v = Vec::new();
        uleb128(1280, &mut v);
        assert_eq!(v, [0x80, 0x0a]);
        v.clear();
        uleb128(50, &mut v);
        assert_eq!(v, [50]);
        v.clear();
        uleb128(127, &mut v);
        uleb128(128, &mut v);
        assert_eq!(v, [0x7f, 0x80, 0x01]);
    }

    /// The fixed constant becomes c_0, and a single dealing's shares are the NTT of the
    /// rotation evaluations (cross-checked against the NTT-domain Horner evaluation).
    #[test]
    fn single_dealing_matches_ntt_evaluation() {
        let seed = [7u8; 32];
        let session = [9u8; 32];
        let constant = DualPolynomial::from_seed(b"constant", 2, 1)
            .unwrap()
            .eval_old(3)
            .unwrap();
        let d = Dealing::single(&seed, &session, 4, 2, Some(&constant)).unwrap();
        let poly_seed = derive32(DEAL_POLY_DST, &seed, &session, None);
        let mut poly = DualPolynomial::from_seed(&poly_seed, 2, 1).unwrap();
        poly.set_constant(&constant.s);
        for k in 0..4u8 {
            let r = verify_opening(
                &session,
                &d.params(),
                d.commitments(),
                d.z_hash(),
                d.z(),
                k as usize,
                d.opening(k as usize).unwrap(),
            )
            .unwrap();
            assert_eq!(r.segment, Segment::Single);
            assert!(r.share.ct_eq(&poly.eval_old(k).unwrap()));
        }
    }
}
