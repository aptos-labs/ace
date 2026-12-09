// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Minimal R_q arithmetic for verifying post-quantum VSS reveals on chain.
///
/// R_q = Z_q[X] / (X^256 + 1) (the 512-th cyclotomic ring, phi = 256), q prime, q = 1 mod 512.
/// See docs/proposals/pq-threshold-prf.md §2.1.
///
/// ## Wire encoding of one R_q element ("element")
///
/// `vector<u64>` of exactly 256 * 5 = 1280 limbs, in coefficient (not NTT) form.
/// Coefficient j occupies limbs [5j, 5j+5), little-endian 64-bit limbs.
/// Every coefficient must be canonical (< q). BCS size: 2 + 10240 = 10242 bytes.
/// Passing elements as `vector<u64>` entry-function arguments lets the VM deserialize them
/// natively, so Move never parses bytes.
///
/// ## What is computed here
///
/// Only what the reveal check needs, all in coefficient form:
/// - `eval_at_root(z, i)`: z(beta_i) for beta_i = zeta_32^i = X^(16 i). Multiplying by a power
///   of X is a signed rotation in X^256 + 1, so this needs only additions mod q.
/// - `eval_at_root_split(z, tail_start, num_coeffs, i)`: the same for a polynomial whose constant
///   term is z[0] and whose higher coefficients are a contiguous run of z starting at
///   `tail_start` (the two segments of a dual `pq_vss` session share z[0]).
/// - `mul_acc_chunk(acc, elements, scalars)`: acc += sum_m scalars[m] * elements[m], where every
///   scalar is a u256 (< 2^256 < q). Products are accumulated without reduction, then one
///   Barrett reduction per coefficient per call.
/// No NTT, no ring multiplication: the reveal check never multiplies two dense ring elements.
///
/// ## Modulus
///
/// `Q0..Q4` / `MU0..MU5` hold the ACE-PQPRF-v1 prime frozen by the Pilvi core crate
/// (worker-components/pilvi/SPEC.md §1.1): the Proth prime q = c * 2^264 + 1 with
/// c = 0x4b95623e69f937, q = 1 mod 2^264 (so q = 1 mod 512), log2 q = 318.24.
/// MU = floor(2^640 / q). Constants are not part of
/// the upgrade-compatibility surface, so a future version bump of q is a compatible upgrade.
/// The code assumes 2^318 <= q < 2^319 (so 2q < 2^320 and MU < 2^384); it does not exploit
/// the sparse limbs of q.
module ace::pq_rq {
    use std::error;

    const E_BAD_ELEMENT: u64 = 1;

    /// Ring degree phi.
    const N_COEFFS: u64 = 256;
    /// u64 limbs per coefficient.
    const LIMBS: u64 = 5;
    /// u64 limbs per element (N_COEFFS * LIMBS).
    const ELEMENT_LIMBS: u64 = 1280;
    /// 2 * N_COEFFS: X^512 = 1 in R_q.
    const TWO_N: u64 = 512;
    /// beta_i = zeta_K^i with K = 32, zeta_K = zeta_512^(512/K) = X^16.
    const ROOT_STEP: u64 = 16;

    const MASK64: u256 = 0xffffffffffffffff;
    const BASE64: u256 = 0x10000000000000000;

    // q = c * 2^264 + 1, c = 0x4b95623e69f937 (Proth prime; ACE-PQPRF-v1, frozen in
    // worker-components/pilvi/SPEC.md §1.1, printed by worker-components/pilvi/scripts/derive_params.py)
    //   = 630646253582802659741402643514281393121333538491601957180938082073745205016810583546044400795649
    // (319 bits, log2 q = 318.24, 2-adicity 264). Little-endian 64-bit limbs.
    const Q0: u256 = 1;
    const Q1: u256 = 0;
    const Q2: u256 = 0;
    const Q3: u256 = 0;
    const Q4: u256 = 5446367344579917568;

    // MU = floor(2^640 / q), little-endian 64-bit limbs (322 bits).
    const MU0: u256 = 8383532818835749823;
    const MU1: u256 = 10088868504756486193;
    const MU2: u256 = 13053661957269592127;
    const MU3: u256 = 5694886495508684104;
    const MU4: u256 = 7138544069930482250;
    const MU5: u256 = 3;

    // ── Public API ───────────────────────────────────────────────────────────

    public fun element_limbs(): u64 { ELEMENT_LIMBS }

    public fun n_coeffs(): u64 { N_COEFFS }

    /// The modulus q as 5 little-endian u64 limbs.
    public fun modulus_limbs(): vector<u64> {
        vector[(Q0 as u64), (Q1 as u64), (Q2 as u64), (Q3 as u64), (Q4 as u64)]
    }

    /// The all-zero element.
    public fun zero(): vector<u64> {
        let out = vector[];
        let i = 0;
        while (i < ELEMENT_LIMBS) {
            out.push_back(0);
            i += 1;
        };
        out
    }

    /// True iff `e` is a well-formed element: 1280 limbs, every coefficient < q.
    public fun is_canonical(e: &vector<u64>): bool {
        if (e.length() != ELEMENT_LIMBS) return false;
        let o = 0;
        while (o < ELEMENT_LIMBS) {
            if (!coeff_lt_q(e, o)) return false;
            o += LIMBS;
        };
        true
    }

    public fun assert_canonical(e: &vector<u64>) {
        assert!(is_canonical(e), error::invalid_argument(E_BAD_ELEMENT));
    }

    /// z(beta_i) = sum_l z[l] * X^(16 i l) in R_q, for z given by its coefficients z[0..t).
    /// Every z[l] must be canonical.
    public fun eval_at_root(z: &vector<vector<u64>>, i: u64): vector<u64> {
        let out = zero();
        let t = z.length();
        let l = 0;
        while (l < t) {
            let shift = (ROOT_STEP * i * l) % TWO_N;
            let negate_all = shift >= N_COEFFS;
            if (negate_all) shift -= N_COEFFS;
            add_rotated(&mut out, &z[l], shift, negate_all);
            l += 1;
        };
        out
    }

    /// p(beta_i) for the polynomial p of degree num_coeffs - 1 with coefficients
    /// (z[0], z[tail_start], z[tail_start + 1], ..., z[tail_start + num_coeffs - 2]).
    /// `eval_at_root_split(z, 1, z.length(), i) == eval_at_root(z, i)`.
    /// Every coefficient used must be canonical.
    public fun eval_at_root_split(z: &vector<vector<u64>>, tail_start: u64, num_coeffs: u64, i: u64): vector<u64> {
        let out = zero();
        let l = 0;
        while (l < num_coeffs) {
            let src = if (l == 0) 0 else tail_start + l - 1;
            let shift = (ROOT_STEP * i * l) % TWO_N;
            let negate_all = shift >= N_COEFFS;
            if (negate_all) shift -= N_COEFFS;
            add_rotated(&mut out, &z[src], shift, negate_all);
            l += 1;
        };
        out
    }

    /// acc += sum_m scalars[m] * elements[m] (mod q), coefficient-wise.
    /// `acc` and every element must be canonical. At most 5 elements per call (bound used by
    /// the overflow analysis below).
    public fun mul_acc_chunk(acc: &mut vector<u64>, elements: &vector<vector<u64>>, scalars: &vector<u256>) {
        let num = elements.length();
        assert!(num == scalars.length() && num <= 5, error::invalid_argument(E_BAD_ELEMENT));
        // Scalar limbs, 4 per scalar.
        let dl = vector[];
        scalars.for_each_ref(|d| {
            let d = *d;
            dl.push_back(d & MASK64);
            dl.push_back((d >> 64) & MASK64);
            dl.push_back((d >> 128) & MASK64);
            dl.push_back(d >> 192);
        });
        let o = 0;
        while (o < ELEMENT_LIMBS) {
            // Columns c_k carry weight 2^(64 k). Each product of a 64-bit limb by a 64-bit limb
            // is < 2^128; a column gets at most 4 products per element plus one acc limb, so
            // with <= 5 elements every column stays < 2^133.
            let c0 = (acc[o] as u256);
            let c1 = (acc[o + 1] as u256);
            let c2 = (acc[o + 2] as u256);
            let c3 = (acc[o + 3] as u256);
            let c4 = (acc[o + 4] as u256);
            let c5 = 0u256;
            let c6 = 0u256;
            let c7 = 0u256;
            let m = 0;
            while (m < num) {
                let e = &elements[m];
                let a0 = (e[o] as u256);
                let a1 = (e[o + 1] as u256);
                let a2 = (e[o + 2] as u256);
                let a3 = (e[o + 3] as u256);
                let a4 = (e[o + 4] as u256);
                let b = 4 * m;
                let d0 = dl[b];
                let d1 = dl[b + 1];
                let d2 = dl[b + 2];
                let d3 = dl[b + 3];
                c0 += a0 * d0;
                c1 += a0 * d1 + a1 * d0;
                c2 += a0 * d2 + a1 * d1 + a2 * d0;
                c3 += a0 * d3 + a1 * d2 + a2 * d1 + a3 * d0;
                c4 += a1 * d3 + a2 * d2 + a3 * d1 + a4 * d0;
                c5 += a2 * d3 + a3 * d2 + a4 * d1;
                c6 += a3 * d3 + a4 * d2;
                c7 += a4 * d3;
                m += 1;
            };
            // Normalize to 64-bit limbs. Value < 6 * 2^575 < 2^578, so 10 limbs suffice.
            let x0 = c0 & MASK64;
            c1 += c0 >> 64;
            let x1 = c1 & MASK64;
            c2 += c1 >> 64;
            let x2 = c2 & MASK64;
            c3 += c2 >> 64;
            let x3 = c3 & MASK64;
            c4 += c3 >> 64;
            let x4 = c4 & MASK64;
            c5 += c4 >> 64;
            let x5 = c5 & MASK64;
            c6 += c5 >> 64;
            let x6 = c6 & MASK64;
            c7 += c6 >> 64;
            let x7 = c7 & MASK64;
            let rest = c7 >> 64;
            let x8 = rest & MASK64;
            let x9 = rest >> 64;
            let (r0, r1, r2, r3, r4) = barrett(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9);
            *acc.borrow_mut(o) = r0;
            *acc.borrow_mut(o + 1) = r1;
            *acc.borrow_mut(o + 2) = r2;
            *acc.borrow_mut(o + 3) = r3;
            *acc.borrow_mut(o + 4) = r4;
            o += LIMBS;
        };
    }

    // ── Internals ────────────────────────────────────────────────────────────

    fun coeff_lt_q(e: &vector<u64>, o: u64): bool {
        let a4 = (e[o + 4] as u256);
        if (a4 != Q4) return a4 < Q4;
        let a3 = (e[o + 3] as u256);
        if (a3 != Q3) return a3 < Q3;
        let a2 = (e[o + 2] as u256);
        if (a2 != Q2) return a2 < Q2;
        let a1 = (e[o + 1] as u256);
        if (a1 != Q1) return a1 < Q1;
        (e[o] as u256) < Q0
    }

    /// out += (-1)^negate_all * X^shift * src, with 0 <= shift < 256, in Z_q[X]/(X^256 + 1).
    fun add_rotated(out: &mut vector<u64>, src: &vector<u64>, shift: u64, negate_all: bool) {
        let j = 0;
        while (j < N_COEFFS) {
            let dst = j + shift;
            let wrapped = dst >= N_COEFFS;
            if (wrapped) dst -= N_COEFFS;
            // X^256 = -1: wrapping flips the sign once more.
            let negate = negate_all != wrapped;
            add_coeff(out, dst * LIMBS, src, j * LIMBS, negate);
            j += 1;
        };
    }

    /// out[od] = out[od] +/- src[so] (mod q). Both inputs canonical; output canonical.
    fun add_coeff(out: &mut vector<u64>, od: u64, src: &vector<u64>, so: u64, negate: bool) {
        let a0 = (out[od] as u256);
        let a1 = (out[od + 1] as u256);
        let a2 = (out[od + 2] as u256);
        let a3 = (out[od + 3] as u256);
        let a4 = (out[od + 4] as u256);
        let b0 = (src[so] as u256);
        let b1 = (src[so + 1] as u256);
        let b2 = (src[so + 2] as u256);
        let b3 = (src[so + 3] as u256);
        let b4 = (src[so + 4] as u256);
        let (r0, r1, r2, r3, r4) = if (negate) {
            // a - b, adding q back on borrow.
            let (s0, s1, s2, s3, s4, borrow) = sub5(a0, a1, a2, a3, a4, b0, b1, b2, b3, b4);
            if (borrow) {
                let (t0, t1, t2, t3, t4, _) = add5(s0, s1, s2, s3, s4, Q0, Q1, Q2, Q3, Q4);
                (t0, t1, t2, t3, t4)
            } else {
                (s0, s1, s2, s3, s4)
            }
        } else {
            // a + b < 2q < 2^320: no carry out of limb 4.
            let (s0, s1, s2, s3, s4, _) = add5(a0, a1, a2, a3, a4, b0, b1, b2, b3, b4);
            if (ge_q6(s0, s1, s2, s3, s4, 0)) {
                let (t0, t1, t2, t3, t4, _) = sub_q6(s0, s1, s2, s3, s4, 0);
                (t0, t1, t2, t3, t4)
            } else {
                (s0, s1, s2, s3, s4)
            }
        };
        *out.borrow_mut(od) = (r0 as u64);
        *out.borrow_mut(od + 1) = (r1 as u64);
        *out.borrow_mut(od + 2) = (r2 as u64);
        *out.borrow_mut(od + 3) = (r3 as u64);
        *out.borrow_mut(od + 4) = (r4 as u64);
    }

    /// 5-limb addition. Returns limbs and the carry out (as u256 0/1).
    fun add5(
        a0: u256, a1: u256, a2: u256, a3: u256, a4: u256,
        b0: u256, b1: u256, b2: u256, b3: u256, b4: u256,
    ): (u256, u256, u256, u256, u256, u256) {
        let s0 = a0 + b0;
        let s1 = a1 + b1 + (s0 >> 64);
        let s2 = a2 + b2 + (s1 >> 64);
        let s3 = a3 + b3 + (s2 >> 64);
        let s4 = a4 + b4 + (s3 >> 64);
        (s0 & MASK64, s1 & MASK64, s2 & MASK64, s3 & MASK64, s4 & MASK64, s4 >> 64)
    }

    /// 5-limb subtraction a - b mod 2^320. Returns limbs and whether it borrowed (a < b).
    fun sub5(
        a0: u256, a1: u256, a2: u256, a3: u256, a4: u256,
        b0: u256, b1: u256, b2: u256, b3: u256, b4: u256,
    ): (u256, u256, u256, u256, u256, bool) {
        let (r0, br) = sub_limb(a0, b0, 0);
        let (r1, br) = sub_limb(a1, b1, br);
        let (r2, br) = sub_limb(a2, b2, br);
        let (r3, br) = sub_limb(a3, b3, br);
        let (r4, br) = sub_limb(a4, b4, br);
        (r0, r1, r2, r3, r4, br == 1)
    }

    fun sub_limb(a: u256, b: u256, borrow: u256): (u256, u256) {
        let sub = b + borrow;
        if (a >= sub) (a - sub, 0) else (a + BASE64 - sub, 1)
    }

    /// r >= q for a 6-limb r.
    fun ge_q6(r0: u256, r1: u256, r2: u256, r3: u256, r4: u256, r5: u256): bool {
        if (r5 != 0) return true;
        if (r4 != Q4) return r4 > Q4;
        if (r3 != Q3) return r3 > Q3;
        if (r2 != Q2) return r2 > Q2;
        if (r1 != Q1) return r1 > Q1;
        r0 >= Q0
    }

    /// r - q for a 6-limb r >= q.
    fun sub_q6(r0: u256, r1: u256, r2: u256, r3: u256, r4: u256, r5: u256): (u256, u256, u256, u256, u256, u256) {
        let (s0, br) = sub_limb(r0, Q0, 0);
        let (s1, br) = sub_limb(r1, Q1, br);
        let (s2, br) = sub_limb(r2, Q2, br);
        let (s3, br) = sub_limb(r3, Q3, br);
        let (s4, br) = sub_limb(r4, Q4, br);
        let (s5, _) = sub_limb(r5, 0, br);
        (s0, s1, s2, s3, s4, s5)
    }

    /// Barrett reduction (HAC 14.42, b = 2^64, k = 5) of x = sum x_i * 2^(64 i), every x_i < 2^64,
    /// x < 2^640. Returns x mod q as 5 little-endian u64 limbs. Generated code; see module docs.
    fun barrett(x0: u256, x1: u256, x2: u256, x3: u256, x4: u256, x5: u256, x6: u256, x7: u256, x8: u256, x9: u256): (u64, u64, u64, u64, u64) {
        let t0 = x4 * MU0;
        let t1 = x4 * MU1 + x5 * MU0;
        let t2 = x4 * MU2 + x5 * MU1 + x6 * MU0;
        let t3 = x4 * MU3 + x5 * MU2 + x6 * MU1 + x7 * MU0;
        let t4 = x4 * MU4 + x5 * MU3 + x6 * MU2 + x7 * MU1 + x8 * MU0;
        let t5 = x4 * MU5 + x5 * MU4 + x6 * MU3 + x7 * MU2 + x8 * MU1 + x9 * MU0;
        let t6 = x5 * MU5 + x6 * MU4 + x7 * MU3 + x8 * MU2 + x9 * MU1;
        let t7 = x6 * MU5 + x7 * MU4 + x8 * MU3 + x9 * MU2;
        let t8 = x7 * MU5 + x8 * MU4 + x9 * MU3;
        let t9 = x8 * MU5 + x9 * MU4;
        let t10 = x9 * MU5;
        let c = t0 >> 64;
        let p1 = t1 + c;
        c = p1 >> 64;
        let p2 = t2 + c;
        c = p2 >> 64;
        let p3 = t3 + c;
        c = p3 >> 64;
        let p4 = t4 + c;
        c = p4 >> 64;
        let p5 = t5 + c;
        c = p5 >> 64;
        let p6 = t6 + c;
        c = p6 >> 64;
        let p7 = t7 + c;
        c = p7 >> 64;
        let p8 = t8 + c;
        c = p8 >> 64;
        let p9 = t9 + c;
        c = p9 >> 64;
        let p10 = t10 + c;
        c = p10 >> 64;
        let h0 = p6 & MASK64;
        let h1 = p7 & MASK64;
        let h2 = p8 & MASK64;
        let h3 = p9 & MASK64;
        let h4 = p10 & MASK64;
        let h5 = c;
        let s0 = h0 * Q0;
        let s1 = h0 * Q1 + h1 * Q0;
        let s2 = h0 * Q2 + h1 * Q1 + h2 * Q0;
        let s3 = h0 * Q3 + h1 * Q2 + h2 * Q1 + h3 * Q0;
        let s4 = h0 * Q4 + h1 * Q3 + h2 * Q2 + h3 * Q1 + h4 * Q0;
        let s5 = h1 * Q4 + h2 * Q3 + h3 * Q2 + h4 * Q1 + h5 * Q0;
        let r2_0 = s0 & MASK64;
        c = s0 >> 64;
        let u1 = s1 + c;
        let r2_1 = u1 & MASK64;
        c = u1 >> 64;
        let u2 = s2 + c;
        let r2_2 = u2 & MASK64;
        c = u2 >> 64;
        let u3 = s3 + c;
        let r2_3 = u3 & MASK64;
        c = u3 >> 64;
        let u4 = s4 + c;
        let r2_4 = u4 & MASK64;
        c = u4 >> 64;
        let u5 = s5 + c;
        let r2_5 = u5 & MASK64;
        let borrow = 0u256;
        let sb0 = r2_0 + borrow;
        let r0 = if (x0 >= sb0) { borrow = 0; x0 - sb0 } else { borrow = 1; x0 + BASE64 - sb0 };
        let sb1 = r2_1 + borrow;
        let r1 = if (x1 >= sb1) { borrow = 0; x1 - sb1 } else { borrow = 1; x1 + BASE64 - sb1 };
        let sb2 = r2_2 + borrow;
        let r2 = if (x2 >= sb2) { borrow = 0; x2 - sb2 } else { borrow = 1; x2 + BASE64 - sb2 };
        let sb3 = r2_3 + borrow;
        let r3 = if (x3 >= sb3) { borrow = 0; x3 - sb3 } else { borrow = 1; x3 + BASE64 - sb3 };
        let sb4 = r2_4 + borrow;
        let r4 = if (x4 >= sb4) { borrow = 0; x4 - sb4 } else { borrow = 1; x4 + BASE64 - sb4 };
        let sb5 = r2_5 + borrow;
        let r5 = if (x5 >= sb5) { x5 - sb5 } else { x5 + BASE64 - sb5 };
        // A final borrow means r1 < r2; the wrap-around adds b^6, which is what HAC prescribes.
        while (ge_q6(r0, r1, r2, r3, r4, r5)) {
            (r0, r1, r2, r3, r4, r5) = sub_q6(r0, r1, r2, r3, r4, r5);
        };
        ((r0 as u64), (r1 as u64), (r2 as u64), (r3 as u64), (r4 as u64))
    }

    // ── Test-only helpers ────────────────────────────────────────────────────

    #[test_only]
    /// Deterministic canonical element from a xorshift64 stream (mirrored by the Python
    /// reference used to produce the expected values below).
    public fun test_element(seed: u64): vector<u64> {
        let x = seed;
        let out = vector[];
        let j = 0;
        while (j < N_COEFFS) {
            let i = 0;
            while (i < 4) {
                x = xorshift(x);
                out.push_back(x);
                i += 1;
            };
            x = xorshift(x);
            out.push_back(x % (Q4 as u64));
            j += 1;
        };
        out
    }

    #[test_only]
    /// Element whose every coefficient is q - 1.
    public fun test_element_q_minus_1(): vector<u64> {
        let out = vector[];
        let j = 0;
        while (j < N_COEFFS) {
            out.push_back((Q0 as u64) - 1);
            out.push_back((Q1 as u64));
            out.push_back((Q2 as u64));
            out.push_back((Q3 as u64));
            out.push_back((Q4 as u64));
            j += 1;
        };
        out
    }

    #[test_only]
    public fun xorshift(x: u64): u64 {
        x = x ^ (x << 13);
        x = x ^ (x >> 7);
        x ^ (x << 17)
    }

    #[test_only]
    fun coeff(e: &vector<u64>, j: u64): vector<u64> {
        let o = j * LIMBS;
        vector[e[o], e[o + 1], e[o + 2], e[o + 3], e[o + 4]]
    }

    #[test]
    fun test_canonical() {
        assert!(is_canonical(&test_element(1)), 0);
        assert!(is_canonical(&test_element_q_minus_1()), 1);
        assert!(is_canonical(&zero()), 2);
        let e = zero();
        *e.borrow_mut(5 * 7) = (Q0 as u64);
        *e.borrow_mut(5 * 7 + 4) = (Q4 as u64);
        assert!(!is_canonical(&e), 3); // coefficient 7 == q
        let short = zero();
        short.pop_back();
        assert!(!is_canonical(&short), 4);
    }

    #[test]
    fun test_mul_acc_known_answers() {
        let a = test_element(1);
        let b = test_element(2);
        let acc = zero();
        mul_acc_chunk(
            &mut acc,
            &vector[a, b],
            &vector[
                0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
                0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef,
            ],
        );
        assert!(is_canonical(&acc), 0);
        assert!(coeff(&acc, 0) == vector[5871878775327886362, 2267024716599512212, 15253079077612836116, 7001279656796620661, 424291425925831016], 1);
        assert!(coeff(&acc, 1) == vector[8056861809915044447, 536313136042611639, 4203729297647362804, 12773148137674883194, 3451568908133974334], 2);
        assert!(coeff(&acc, 100) == vector[7019749243662405772, 5073873139990265946, 12135937686456651199, 10208472378383788977, 4752052050564739213], 3);
        assert!(coeff(&acc, 255) == vector[17489088600412585646, 17642889289674916598, 11875938867578923111, 3503488621556715437, 3016657296874868443], 4);
    }

    #[test]
    fun test_mul_acc_worst_case_inputs() {
        // acc = c, five elements of all (q - 1), every scalar 2^256 - 1: the largest sums.
        let acc = test_element(3);
        let qm1 = test_element_q_minus_1();
        let d = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff;
        mul_acc_chunk(&mut acc, &vector[qm1, qm1, qm1, qm1, qm1], &vector[d, d, d, d, d]);
        assert!(is_canonical(&acc), 0);
        assert!(coeff(&acc, 0) == vector[3246809288, 3458978961873255618, 12475830192055012923, 10373433882910765159, 2989467004630237890], 1);
        assert!(coeff(&acc, 1) == vector[13393946658098489863, 797952065351160278, 9109147070044386165, 6030330755079789651, 1180763319054660390], 2);
        assert!(coeff(&acc, 100) == vector[961812835688496680, 17233939493719730591, 13694949179326698636, 16481726638611013797, 1717732860168972447], 3);
        assert!(coeff(&acc, 255) == vector[8138065644175220097, 10657976954478968262, 193548856734057789, 11308878250506274935, 2041622795325338146], 4);
    }

    #[test]
    fun test_eval_at_root_known_answers() {
        let z = vector[test_element(1), test_element(2), test_element(3)];
        let e3 = eval_at_root(&z, 3);
        assert!(is_canonical(&e3), 0);
        assert!(coeff(&e3, 0) == vector[2229356033480493685, 437286637571424779, 1466790831121497942, 11901959735231992997, 5187136334356046529], 1);
        assert!(coeff(&e3, 1) == vector[1376310580336454164, 7376078229566983244, 9957302836944191357, 12406686663892322507, 1428131579534863306], 2);
        assert!(coeff(&e3, 100) == vector[10179832407959172493, 7839199355171761573, 12996805528504262719, 5869246003208072526, 2934763541909008605], 3);
        assert!(coeff(&e3, 255) == vector[11041655913572663327, 13534844492784815762, 2854357982435437880, 8986434307611214246, 1384169266090086994], 4);
        let e17 = eval_at_root(&z, 17);
        assert!(coeff(&e17, 0) == vector[15289997370737509306, 1679580259657942399, 581806815677383931, 15833726532626728078, 3038565935028107030], 5);
        assert!(coeff(&e17, 1) == vector[1470123663412282376, 6021993517963090688, 7466541631246779928, 11625748779262674005, 4560725133856681404], 6);
        assert!(coeff(&e17, 100) == vector[16139932846116624488, 10116125920503212744, 9616241105357430974, 17291484612110222143, 346563141930810484], 7);
        assert!(coeff(&e17, 255) == vector[17761782808030950833, 6500917303221886044, 14280942492517277859, 7022124054915561631, 2339712942299412012], 8);
        // beta_0 = 1: z(1) = z[0] + z[1] + z[2].
        let e0 = eval_at_root(&z, 0);
        let s = zero();
        mul_acc_chunk(&mut s, &z, &vector[1, 1, 1]);
        assert!(e0 == s, 9);
    }

    #[test]
    /// The dual-session layout [c0, a1, a2, b1]: the a-part is (c0, a1, a2), the b-part (c0, b1).
    fun test_eval_at_root_split() {
        let z = vector[test_element(4), test_element(5), test_element(6), test_element(7)];
        let a = vector[z[0], z[1], z[2]];
        let b = vector[z[0], z[3]];
        assert!(eval_at_root_split(&z, 1, 3, 5) == eval_at_root(&a, 5), 0);
        assert!(eval_at_root_split(&z, 3, 2, 19) == eval_at_root(&b, 19), 1);
        assert!(eval_at_root_split(&z, 1, 4, 7) == eval_at_root(&z, 7), 2);
        assert!(eval_at_root_split(&z, 9, 1, 3) == z[0], 3); // constant only: tail unused
    }
}
