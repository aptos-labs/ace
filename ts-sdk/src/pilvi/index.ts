// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Client side of the ACE-PQPRF-v1 Pilvi dPRF: partial parsing, reconstruction from a t-subset,
 * robust decoding of untrusted worker responses and the output KDF.
 *
 * Normative reference: `worker-components/pilvi/SPEC.md` §3.3–§5 (frozen). Checked against
 * `test-fixtures/pilvi-dprf-kat-v1.json`. Only the client half is here: hashing the input and
 * partial evaluation happen on the workers.
 *
 * Arithmetic. A partial coefficient c ∈ [0, 2^95) is held as five 19-bit limbs. The
 * coefficients ℓ of ξλ_i(T) are exact small integers: a product of at most 6 factors D[d] with
 * 16 coefficients in {−1, 0, 1}, scaled by 8/2^{|T|−1}, so |ℓ| ≤ 2^21 for |T| ≤ 7. Each limb
 * accumulator then stays below 7·16·2^21·2^19 < 2^47 and is exact in a float64. Reduction mod
 * 2^95 only needs the carry-normalized limbs with the top limb taken mod 2^19.
 */

import { sha3_256 } from "@noble/hashes/sha3";

export const PHI = 256;
export const LOG_P = 95;
export const K = 32;
export const XI = 8;
export const MAX_N = 20;
export const MAX_T = 7;
export const WIRE_VERSION = 0x01;
export const KIND_PARTIAL = 0x02;
export const HEADER_LEN = 3;
export const PARTIAL_BODY_LEN = 3040;
export const PARTIAL_LEN = HEADER_LEN + PARTIAL_BODY_LEN;
export const KDF_DST = new TextEncoder().encode("ACE-PQPRF-v1/KDF");

const LIMB_BITS = 19;
const LIMBS = 5; // 5 · 19 = 95
const LIMB = 1 << LIMB_BITS;

/** Fault bound f = ⌊(n−1)/3⌋ (PQ proposal §3.4). */
export function faultBound(n: number): number {
    return Math.floor(Math.max(n - 1, 0) / 3);
}

/** Reconstruction threshold t = f + 1 (PQ proposal §3.4). */
export function threshold(n: number): number {
    return faultBound(n) + 1;
}

/** The derived (n, t, f) of a PQ committee, 1 ≤ n ≤ 20. */
export function thresholdForCommittee(n: number): { n: number; t: number; f: number } {
    if (!Number.isInteger(n) || n < 1 || n > MAX_N) {
        throw new PilviError("InvalidParameters", "committee size must be in 1..=20");
    }
    return { n, t: threshold(n), f: faultBound(n) };
}

export type PilviErrorKind =
    | "InvalidParameters"
    | "InvalidEncoding"
    | "InvalidIndex"
    | "DuplicateIndex"
    | "NotEnoughResponses"
    | "NoConsistentSet";

export class PilviError extends Error {
    constructor(readonly kind: PilviErrorKind, message: string) {
        super(`pilvi: ${kind}: ${message}`);
        this.name = "PilviError";
    }
}

/** A partial evaluation c_i ∈ R_p: 256 coefficients in [0, 2^95), as 19-bit limbs. */
export class Partial {
    /** `limbs[5·m + j]` is limb j (weight 2^{19j}) of coefficient m. */
    readonly limbs: Int32Array;

    private constructor(limbs: Int32Array) {
        this.limbs = limbs;
    }

    /** From 256 coefficients, each in [0, 2^95). */
    static fromCoefficients(c: bigint[]): Partial {
        if (c.length !== PHI) throw new PilviError("InvalidEncoding", "a partial has 256 coefficients");
        const limbs = new Int32Array(PHI * LIMBS);
        for (let m = 0; m < PHI; m++) {
            let v = c[m];
            if (v < 0n || v >= 1n << BigInt(LOG_P)) {
                throw new PilviError("InvalidEncoding", `coefficient ${m} out of range`);
            }
            for (let j = 0; j < LIMBS; j++) {
                limbs[LIMBS * m + j] = Number(v & BigInt(LIMB - 1));
                v >>= BigInt(LIMB_BITS);
            }
        }
        return new Partial(limbs);
    }

    coefficients(): bigint[] {
        const out: bigint[] = [];
        for (let m = 0; m < PHI; m++) {
            let v = 0n;
            for (let j = LIMBS - 1; j >= 0; j--) {
                v = (v << BigInt(LIMB_BITS)) | BigInt(this.limbs[LIMBS * m + j]);
            }
            out.push(v);
        }
        return out;
    }

    /** Parse the 3040-byte body: 256 coefficients × 95 bits, one little-endian bit stream. */
    static fromBody(body: Uint8Array): Partial {
        if (body.length !== PARTIAL_BODY_LEN) {
            throw new PilviError("InvalidEncoding", `partial body must be ${PARTIAL_BODY_LEN} bytes`);
        }
        const limbs = new Int32Array(PHI * LIMBS);
        // Every limb is 19 consecutive stream bits starting at bit 19·(5m + j).
        for (let l = 0; l < PHI * LIMBS; l++) {
            const start = l * LIMB_BITS;
            let v = 0;
            for (let b = 0; b < LIMB_BITS; b++) {
                const s = start + b;
                v |= ((body[s >> 3] >> (s & 7)) & 1) << b;
            }
            limbs[l] = v;
        }
        return new Partial(limbs);
    }

    toBody(): Uint8Array {
        const body = new Uint8Array(PARTIAL_BODY_LEN);
        for (let l = 0; l < PHI * LIMBS; l++) {
            const v = this.limbs[l];
            const start = l * LIMB_BITS;
            for (let b = 0; b < LIMB_BITS; b++) {
                if ((v >> b) & 1) {
                    const s = start + b;
                    body[s >> 3] |= 1 << (s & 7);
                }
            }
        }
        return body;
    }

    equals(other: Partial): boolean {
        for (let l = 0; l < this.limbs.length; l++) {
            if (this.limbs[l] !== other.limbs[l]) return false;
        }
        return true;
    }
}

/** Parse a partial's wire bytes (SPEC.md §4): `01 02 i ‖ 3040 B`. Returns its slot `i`. */
export function deserializePartial(bytes: Uint8Array): { slot: number; partial: Partial } {
    if (bytes.length !== PARTIAL_LEN) {
        throw new PilviError("InvalidEncoding", `partial must be ${PARTIAL_LEN} bytes, got ${bytes.length}`);
    }
    if (bytes[0] !== WIRE_VERSION) throw new PilviError("InvalidEncoding", `unknown wire version ${bytes[0]}`);
    if (bytes[1] !== KIND_PARTIAL) throw new PilviError("InvalidEncoding", `wrong kind ${bytes[1]} (want partial)`);
    const slot = bytes[2];
    if (slot >= MAX_N) throw new PilviError("InvalidIndex", `slot ${slot} ≥ 20`);
    return { slot, partial: Partial.fromBody(bytes.subarray(HEADER_LEN)) };
}

export function serializePartial(slot: number, partial: Partial): Uint8Array {
    const out = new Uint8Array(PARTIAL_LEN);
    out[0] = WIRE_VERSION;
    out[1] = KIND_PARTIAL;
    out[2] = slot;
    out.set(partial.toBody(), HEADER_LEN);
    return out;
}

// ── ξλ_i(T) (SPEC.md §3.3) ───────────────────────────────────────────────────────

/** D[d] = 2/(1 − ζ_32^d) = Σ_{k<h} ζ_32^{dk}, h = 16/2^{v2(d)}, in the basis Y^m (m < 16), Y^16 = −1. */
const D_TABLE: number[][] = (() => {
    const t: number[][] = [];
    for (let d = 0; d < K; d++) {
        const row = new Array<number>(16).fill(0);
        if (d > 0) {
            let v2 = 0;
            while (((d >> v2) & 1) === 0) v2++;
            const h = 16 >> v2;
            for (let k = 0; k < h; k++) {
                const e = (d * k) % K;
                if (e < 16) row[e] += 1;
                else row[e - 16] -= 1;
            }
        }
        t.push(row);
    }
    return t;
})();

/** Negacyclic product in Z[Y]/(Y^16 + 1), exact integers. */
function mul16(a: number[], b: number[]): number[] {
    const r = new Array<number>(16).fill(0);
    for (let i = 0; i < 16; i++) {
        if (a[i] === 0) continue;
        for (let j = 0; j < 16; j++) {
            if (b[j] === 0) continue;
            const p = a[i] * b[j];
            if (i + j < 16) r[i + j] += p;
            else r[i + j - 16] -= p;
        }
    }
    return r;
}

/**
 * ξλ_i(T) as exact signed integers ℓ_m (coefficient of X^{16m}, m < 16):
 * `8 · Π_{k∈T, k≠i} D[(i − k) mod 32] / 2^{|T|−1}`. Integral for |T| ≤ 8 (SPEC.md §3.3).
 */
export function xiLambda(i: number, set: number[]): number[] {
    if (set.length === 0 || set.length > MAX_T) throw new PilviError("InvalidParameters", "1 ≤ |T| ≤ 7");
    let acc = new Array<number>(16).fill(0);
    acc[0] = 1;
    let cnt = 0;
    for (const k of set) {
        if (k === i) continue;
        acc = mul16(acc, D_TABLE[(((i - k) % K) + K) % K]);
        cnt++;
    }
    const scale = XI / 2 ** cnt;
    return acc.map((x) => {
        const v = x * scale;
        if (!Number.isInteger(v)) throw new Error("pilvi: ξλ_i(T) is not integral (|T| > 8?)");
        return v === 0 ? 0 : v; // no -0
    });
}

/** ℓ mod 2^95, as the SPEC/KAT write it. */
export function xiLambdaModP(i: number, set: number[]): bigint[] {
    const p = 1n << BigInt(LOG_P);
    return xiLambda(i, set).map((v) => ((BigInt(v) % p) + p) % p);
}

// ── Reconstruction (SPEC.md §3.3) and bit order (§3.4) ──────────────────────────

/** ⌊v⌉_2 for v ∈ Z_{2^95} (SPEC.md §3.3 step 6): ((v + 2^93) mod 2^95) >> 94. */
export function roundPToBit(v: bigint): number {
    const p = 1n << BigInt(LOG_P);
    return Number((((v + (1n << BigInt(LOG_P - 2))) % p) >> BigInt(LOG_P - 1)) & 1n);
}

function validateIndices(slots: number[], n: number): void {
    let seen = 0;
    for (const i of slots) {
        if (!Number.isInteger(i) || i < 0 || i >= n) throw new PilviError("InvalidIndex", `slot ${i}`);
        if (seen & (1 << i)) throw new PilviError("DuplicateIndex", `slot ${i}`);
        seen |= 1 << i;
    }
}

/** Rec over pre-validated parts. */
function recUnchecked(parts: Array<{ slot: number; partial: Partial }>): Uint8Array {
    const set = parts.map((p) => p.slot);
    const acc = new Float64Array(PHI * LIMBS);
    for (const { slot, partial } of parts) {
        const l = xiLambda(slot, set);
        const c = partial.limbs;
        for (let m = 0; m < 16; m++) {
            const lm = l[m];
            if (lm === 0) continue;
            const sh = 16 * m;
            // X^{sh}·c: index j → j + sh, negated when it wraps past 255.
            for (let j = 0; j < PHI; j++) {
                const dst = j + sh;
                const f = dst < PHI ? lm : -lm;
                const o = LIMBS * (dst < PHI ? dst : dst - PHI);
                const s = LIMBS * j;
                acc[o] += f * c[s];
                acc[o + 1] += f * c[s + 1];
                acc[o + 2] += f * c[s + 2];
                acc[o + 3] += f * c[s + 3];
                acc[o + 4] += f * c[s + 4];
            }
        }
    }
    const out = new Uint8Array(32);
    for (let m = 0; m < PHI; m++) {
        const o = LIMBS * m;
        let carry = 0;
        for (let j = 0; j < LIMBS - 1; j++) {
            const v = acc[o + j] + carry;
            carry = Math.floor(v / LIMB);
        }
        // Top limb (bits 76..94) of w mod 2^95; + 2^93 = + 2^17 in that limb; take bit 18.
        let top = (acc[o + LIMBS - 1] + carry + (1 << 17)) % LIMB;
        if (top < 0) top += LIMB;
        const bit = (top >> 18) & 1;
        out[m >> 3] |= bit << (m & 7);
    }
    acc.fill(0);
    return out;
}

/**
 * Rec(T, (c_i)_{i∈T}) for one t-subset (SPEC.md §3.3): the 32-byte PRF value. Slots distinct,
 * < 20, 1 ≤ |T| ≤ 7. No robustness: use {@link robustDecode} on untrusted responses.
 */
export function reconstruct(parts: Array<{ slot: number; partial: Partial }>): Uint8Array {
    if (parts.length === 0 || parts.length > MAX_T) {
        throw new PilviError("InvalidParameters", "reconstruct needs 1..=7 partials");
    }
    validateIndices(parts.map((p) => p.slot), MAX_N);
    return recUnchecked(parts);
}

// ── Robust decoding (SPEC.md §5) ──────────────────────────────────────────────────

/** Call `f` on every k-subset of 0..n (sorted) in lexicographic order until it returns false. */
function forEachSubset(n: number, k: number, f: (s: number[]) => boolean): void {
    if (k > n) return;
    const idx = Array.from({ length: k }, (_, i) => i);
    for (;;) {
        if (!f(idx)) return;
        let i = k;
        while (i > 0 && idx[i - 1] === i - 1 + n - k) i--;
        if (i === 0) return;
        idx[i - 1]++;
        for (let j = i; j < k; j++) idx[j] = idx[j - 1] + 1;
    }
}

export function binom(n: number, k: number): number {
    if (k > n) return 0;
    let r = 1;
    for (let i = 0; i < k; i++) r = (r * (n - i)) / (i + 1);
    return r;
}

function checkParams(n: number, t: number, f: number): void {
    if (!Number.isInteger(t) || t < 1 || t > MAX_T) throw new PilviError("InvalidParameters", "t must be in 1..=7");
    if (!Number.isInteger(n) || n > MAX_N) throw new PilviError("InvalidParameters", "n must be ≤ 20");
    if (!Number.isInteger(f) || f < 0 || n < t + 2 * f) {
        throw new PilviError("InvalidParameters", "robust decoding needs n ≥ t + 2f");
    }
}

function eqBytes(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
}

/**
 * Robust decoding of untrusted worker responses (SPEC.md §5; PQ proposal §4.3).
 *
 * Output V iff some set S of t+f responders has **every** t-subset reconstructing to V. Sets
 * S are tried in lexicographic order of response position (put the earliest arrivals first),
 * and for each S all C(t+f, t) t-subsets are checked; t-subset values are memoized. There is
 * deliberately no "a few subsets agree" shortcut (unsound).
 *
 * Throws `PilviError` `NotEnoughResponses` (< t+f responses) or `NoConsistentSet` (more than f
 * faulty responses among them, or too few honest ones yet).
 */
export function robustDecode(
    responses: Array<{ slot: number; partial: Partial }>,
    n: number,
    t: number,
    f: number,
): Uint8Array {
    checkParams(n, t, f);
    validateIndices(responses.map((r) => r.slot), n);
    const m = responses.length;
    const need = t + f;
    if (m < need) throw new PilviError("NotEnoughResponses", `got ${m}, need ${need}`);

    const memo = new Map<number, Uint8Array>();
    const evalSubset = (abs: number[]): Uint8Array => {
        let mask = 0;
        for (const j of abs) mask |= 1 << j;
        let v = memo.get(mask);
        if (v === undefined) {
            v = recUnchecked(abs.map((j) => responses[j]));
            memo.set(mask, v);
        }
        return v;
    };

    let result: Uint8Array | undefined;
    const abs = new Array<number>(t).fill(0);
    forEachSubset(m, need, (sset) => {
        let first: Uint8Array | undefined;
        let consistent = true;
        forEachSubset(need, t, (sub) => {
            for (let a = 0; a < t; a++) abs[a] = sset[sub[a]];
            const v = evalSubset(abs);
            if (first === undefined) first = v;
            else consistent = eqBytes(first, v);
            return consistent;
        });
        if (consistent) {
            result = first;
            return false;
        }
        return true;
    });
    if (result === undefined) {
        throw new PilviError("NoConsistentSet", `no ${need} of the ${m} responses agree on every ${t}-subset`);
    }
    return new Uint8Array(result);
}

/** out = SHA3-256("ACE-PQPRF-v1/KDF" ‖ prf_value ‖ x) (SPEC.md §3.5). */
export function deriveOutput(prfValue: Uint8Array, x: Uint8Array): Uint8Array {
    if (prfValue.length !== 32) throw new PilviError("InvalidParameters", "prf value is 32 bytes");
    const pre = new Uint8Array(KDF_DST.length + 32 + x.length);
    pre.set(KDF_DST, 0);
    pre.set(prfValue, KDF_DST.length);
    pre.set(x, KDF_DST.length + 32);
    return sha3_256(pre);
}
