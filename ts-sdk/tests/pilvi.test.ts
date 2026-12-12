// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

// Client half of the ACE-PQPRF-v1 Pilvi dPRF against the frozen KATs
// (test-fixtures/pilvi-dprf-kat-v1.json, worker-components/pilvi/SPEC.md §3.3–§5).

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import * as pilvi from "../src/pilvi";

const KAT_PATH = resolve(__dirname, "../../test-fixtures/pilvi-dprf-kat-v1.json");

type Kat = {
    params: Record<string, unknown>;
    rounding: { p_to_u: Array<{ v_hex: string; round_u: number }> };
    xi_lambda: Array<{ set: number[]; i: number; coeffs_x16m_mod_p_hex: string[] }>;
    end_to_end: Array<{
        n: number; t: number; f: number;
        x_hex: string;
        partials_hex: string[];
        subset_reconstructions: Array<{ set: number[]; prf_value_hex: string }>;
        prf_value_hex: string;
        output_hex: string;
    }>;
    robust_decode: Array<{
        label: string; n: number; t: number; f: number;
        responses_hex: string[];
        expected: { prf_value_hex?: string; error?: string };
    }>;
};

const kat: Kat = JSON.parse(readFileSync(KAT_PATH, "utf8"));
const parse = (h: string) => pilvi.deserializePartial(hexToBytes(h));

describe("pilvi parameters", () => {
    it("match the KAT params", () => {
        expect(kat.params.phi).toBe(pilvi.PHI);
        expect(kat.params.log_p).toBe(pilvi.LOG_P);
        expect(kat.params.K).toBe(pilvi.K);
        expect(kat.params.xi).toBe(pilvi.XI);
        expect(kat.params.max_n).toBe(pilvi.MAX_N);
        expect(kat.params.max_t).toBe(pilvi.MAX_T);
        expect(kat.params.partial_len).toBe(pilvi.PARTIAL_LEN);
        expect(kat.params.kind_partial).toBe(pilvi.KIND_PARTIAL);
        expect(kat.params.wire_version).toBe(pilvi.WIRE_VERSION);
        expect(kat.params.kdf_dst).toBe("ACE-PQPRF-v1/KDF");
    });

    it("derive (t, f) from n", () => {
        expect(pilvi.thresholdForCommittee(4)).toEqual({ n: 4, t: 2, f: 1 });
        expect(pilvi.thresholdForCommittee(7)).toEqual({ n: 7, t: 3, f: 2 });
        expect(pilvi.thresholdForCommittee(10)).toEqual({ n: 10, t: 4, f: 3 });
        expect(pilvi.thresholdForCommittee(20)).toEqual({ n: 20, t: 7, f: 6 });
        expect(() => pilvi.thresholdForCommittee(21)).toThrow();
    });
});

describe("pilvi rounding p → u (SPEC.md §3.3 step 6)", () => {
    it("matches every KAT vector", () => {
        for (const v of kat.rounding.p_to_u) {
            expect(pilvi.roundPToBit(BigInt("0x" + v.v_hex)), v.v_hex).toBe(v.round_u);
        }
    });
});

describe("pilvi ξλ_i(T) (SPEC.md §3.3)", () => {
    it("matches every KAT set", () => {
        expect(kat.xi_lambda.length).toBeGreaterThan(0);
        for (const c of kat.xi_lambda) {
            const got = pilvi.xiLambdaModP(c.i, c.set).map((x) => x.toString(16));
            expect(got, `i=${c.i} set=${c.set}`).toEqual(c.coeffs_x16m_mod_p_hex);
        }
    });

    it("stays within the float64-exact bound for every |T| ≤ 7 among 20 slots (sampled)", () => {
        // Exhaustive over consecutive and strided sets; |ℓ| ≤ 2^21 keeps limb sums < 2^53.
        let max = 0;
        for (let t = 1; t <= 7; t++) {
            for (let stride = 1; stride <= 3; stride++) {
                for (let start = 0; start < 20; start++) {
                    const set = Array.from({ length: t }, (_, k) => (start + k * stride) % 20);
                    if (new Set(set).size !== t) continue;
                    for (const i of set) {
                        for (const v of pilvi.xiLambda(i, set)) max = Math.max(max, Math.abs(v));
                    }
                }
            }
        }
        expect(max).toBeLessThanOrEqual(2 ** 21);
    });
});

describe("pilvi partial wire format (SPEC.md §4)", () => {
    it("round-trips every KAT partial and rejects malformed headers", () => {
        for (const e of kat.end_to_end) {
            e.partials_hex.forEach((h, i) => {
                const { slot, partial } = parse(h);
                expect(slot).toBe(i);
                expect(bytesToHex(pilvi.serializePartial(slot, partial))).toBe(h);
                expect(pilvi.Partial.fromCoefficients(partial.coefficients()).equals(partial)).toBe(true);
            });
        }
        const good = hexToBytes(kat.end_to_end[0].partials_hex[0]);
        const bad = (mut: (b: Uint8Array) => Uint8Array) => () => pilvi.deserializePartial(mut(good.slice()));
        expect(bad((b) => b.subarray(0, b.length - 1))).toThrow(/InvalidEncoding/);
        expect(bad((b) => { b[0] = 2; return b; })).toThrow(/version/);
        expect(bad((b) => { b[1] = 1; return b; })).toThrow(/kind/);
        expect(bad((b) => { b[2] = 20; return b; })).toThrow(/InvalidIndex/);
    });
});

describe("pilvi reconstruction and KDF (SPEC.md §3.3–§3.5)", () => {
    for (const e of kat.end_to_end) {
        it(`(n, t) = (${e.n}, ${e.t}): subset reconstructions, PRF value, KDF output`, () => {
            const parts = e.partials_hex.map(parse);
            for (const s of e.subset_reconstructions) {
                const v = pilvi.reconstruct(s.set.map((i) => parts[i]));
                expect(bytesToHex(v)).toBe(s.prf_value_hex);
            }
            // Every consecutive t-subset agrees with the PRF value.
            for (let start = 0; start < e.n; start++) {
                const sub = Array.from({ length: e.t }, (_, k) => parts[(start + k) % e.n]);
                expect(bytesToHex(pilvi.reconstruct(sub))).toBe(e.prf_value_hex);
            }
            const v = pilvi.robustDecode(parts, e.n, e.t, e.f);
            expect(bytesToHex(v)).toBe(e.prf_value_hex);
            expect(bytesToHex(pilvi.deriveOutput(v, hexToBytes(e.x_hex)))).toBe(e.output_hex);
        });
    }
});

describe("pilvi robust decoding (SPEC.md §5)", () => {
    for (const c of kat.robust_decode) {
        it(`KAT: ${c.label} (n=${c.n}, t=${c.t}, f=${c.f})`, () => {
            const responses = c.responses_hex.map(parse);
            if (c.expected.prf_value_hex !== undefined) {
                expect(bytesToHex(pilvi.robustDecode(responses, c.n, c.t, c.f))).toBe(c.expected.prf_value_hex);
            } else {
                expect(() => pilvi.robustDecode(responses, c.n, c.t, c.f)).toThrow(c.expected.error!);
            }
        });
    }

    const e = kat.end_to_end[1]; // (10, 4, 3)
    const honest = () => e.partials_hex.map(parse);
    const junk = (slot: number, seed: number) => {
        const coeffs: bigint[] = [];
        let s = BigInt(seed) + 1n;
        for (let m = 0; m < pilvi.PHI; m++) {
            s = (s * 6364136223846793005n + 1442695040888963407n) & ((1n << 128n) - 1n);
            coeffs.push(s >> 33n);
        }
        return { slot, partial: pilvi.Partial.fromCoefficients(coeffs) };
    };

    it("tolerates f wrong partials anywhere and f missing workers", () => {
        // f = 3 junk partials, placed first, among all n responses.
        const r = honest();
        for (const k of [0, 4, 9]) r[k] = junk(k, k);
        expect(bytesToHex(pilvi.robustDecode(r, e.n, e.t, e.f))).toBe(e.prf_value_hex);
        // f offline: the n − f = 7 = t + f responses left are all honest.
        const online = honest().filter((_, k) => ![1, 5, 7].includes(k));
        expect(bytesToHex(pilvi.robustDecode(online, e.n, e.t, e.f))).toBe(e.prf_value_hex);
    });

    it("never outputs a wrong value with more than f wrong partials", () => {
        // f + 1 = 4 wrong partials among all 10: 6 honest ≥ t + f − 1 but < t + f: error.
        const r = honest();
        for (const k of [0, 2, 4, 6]) r[k] = junk(k, 100 + k);
        expect(() => pilvi.robustDecode(r, e.n, e.t, e.f)).toThrow(/NoConsistentSet/);
        // Colluding wrong partials (consistent among themselves) still cannot make a set of t + f.
        const fake = honest();
        const fakeKey = [0, 1, 2, 3].map((k) => junk(k, 7));
        for (const k of [0, 1, 2, 3]) fake[k] = { slot: k, partial: fakeKey[k].partial };
        const res = (() => {
            try {
                return bytesToHex(pilvi.robustDecode(fake, e.n, e.t, e.f));
            } catch (err) {
                return (err as Error).message;
            }
        })();
        expect(res === e.prf_value_hex || /NoConsistentSet/.test(res)).toBe(true);
    });

    it("rejects too few responses, duplicates and out-of-range slots", () => {
        expect(() => pilvi.robustDecode(honest().slice(0, 6), e.n, e.t, e.f)).toThrow(/NotEnoughResponses/);
        const dup = honest();
        dup[1] = { slot: 0, partial: dup[1].partial };
        expect(() => pilvi.robustDecode(dup, e.n, e.t, e.f)).toThrow(/DuplicateIndex/);
        // n = 9 (with f = 2 so that n ≥ t + 2f): slot 9 is out of range.
        expect(() => pilvi.robustDecode(honest(), 9, e.t, 2)).toThrow(/InvalidIndex/);
        expect(() => pilvi.robustDecode(honest(), e.n, e.t, 4)).toThrow(/InvalidParameters/);
    });

    it("does the honest-case work at (20, 7, 6), C(13, 7) = 1716 reconstructions, in seconds", () => {
        // There is no (20, 7) KAT sharing; time 1716 seven-partial reconstructions instead (the
        // memoized honest-case cost of robust decoding at the largest committee).
        const sevenParts = Array.from({ length: 7 }, (_, k) => junk(k * 3, k));
        const t0 = Date.now();
        for (let k = 0; k < pilvi.binom(13, 7); k++) pilvi.reconstruct(sevenParts);
        const ms = Date.now() - t0;
        console.log(`pilvi: 1716 reconstructions of 7 partials: ${ms} ms`);
        expect(ms).toBeLessThan(30_000);
    });
});
