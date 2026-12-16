// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import * as pke from "../src/pke";
import * as xwing from "../src/pke/xwing";

const FIXTURE_DIR = resolve(__dirname, "../../test-fixtures");
const DRAFT_PATH = resolve(FIXTURE_DIR, "xwing-kem-draft-vectors.json");
const CROSS_PATH = resolve(FIXTURE_DIR, "xwing-pke-cross-impl.json");

type DraftVectors = {
    vectors: Array<{ seed: string; sk: string; pk: string; eseed: string; ct: string; ss: string }>;
};
type Randomized = { plaintext_hex: string; ad_hex: string; ciphertext_inner_hex: string };
type CrossFixture = {
    seed: string;
    encryption_key_inner_hex: string;
    decryption_key_inner_hex: string;
    derand_cases: Array<{
        name: string;
        plaintext_hex: string;
        ad_hex: string;
        eseed_hex: string;
        ciphertext_inner_hex: string;
    }>;
    rust_randomized: Randomized;
    typescript_randomized: Randomized;
};

const utf8 = (s: string) => new TextEncoder().encode(s);
const draft: DraftVectors = JSON.parse(readFileSync(DRAFT_PATH, "utf8"));
const cross: CrossFixture = JSON.parse(readFileSync(CROSS_PATH, "utf8"));

describe("X-Wing KEM (draft-connolly-cfrg-xwing-kem-11 Appendix C)", () => {
    it("matches all official test vectors", () => {
        expect(draft.vectors.length).toBe(3);
        for (const v of draft.vectors) {
            const { encryptionKey, decryptionKey } = xwing.keygenFromSeed(hexToBytes(v.seed));
            expect(bytesToHex(decryptionKey.sk)).toBe(v.sk);
            expect(bytesToHex(encryptionKey.pk)).toBe(v.pk);
            const { kemCt, sharedSecret } = xwing.encapsulateDerand(encryptionKey, hexToBytes(v.eseed));
            expect(bytesToHex(kemCt)).toBe(v.ct);
            expect(bytesToHex(sharedSecret)).toBe(v.ss);
            expect(bytesToHex(xwing.decapsulate(decryptionKey, kemCt))).toBe(v.ss);
        }
    });
});

describe("X-Wing PKE cross-implementation fixtures (Rust <-> TS)", () => {
    const { encryptionKey: ek, decryptionKey: dk } = xwing.keygenFromSeed(hexToBytes(cross.seed));

    it("derives the same keys as Rust", () => {
        expect(bytesToHex(ek.toBytes())).toBe(cross.encryption_key_inner_hex);
        expect(bytesToHex(dk.toBytes())).toBe(cross.decryption_key_inner_hex);
    });

    it("derandomized encryption is byte-identical to Rust", () => {
        for (const c of cross.derand_cases) {
            const ct = xwing.encryptDerand({
                encryptionKey: ek,
                plaintext: hexToBytes(c.plaintext_hex),
                aad: hexToBytes(c.ad_hex),
                eseed: hexToBytes(c.eseed_hex),
            });
            expect(bytesToHex(ct.toBytes()), c.name).toBe(c.ciphertext_inner_hex);
            const pt = xwing.decryptSync(dk, ct, hexToBytes(c.ad_hex));
            expect(pt.isOk).toBe(true);
            expect(bytesToHex(pt.okValue!)).toBe(c.plaintext_hex);
        }
    });

    it("decrypts the Rust randomized ciphertext", () => {
        const r = cross.rust_randomized;
        const ct = xwing.Ciphertext.fromHex(r.ciphertext_inner_hex).unwrapOrThrow("parse");
        const pt = xwing.decryptSync(dk, ct, hexToBytes(r.ad_hex));
        expect(pt.isOk).toBe(true);
        expect(bytesToHex(pt.okValue!)).toBe(r.plaintext_hex);
    });

    it("decrypts the checked-in TS randomized ciphertext (Rust checks the same bytes)", async () => {
        if (process.env.XWING_FIXTURE_REGEN === "1") {
            const plaintext = utf8("typescript randomized -> rust");
            const aad = utf8("ace-xwing-fixture/typescript");
            const ct = await xwing.encrypt({ encryptionKey: ek, plaintext, aad });
            cross.typescript_randomized = {
                plaintext_hex: bytesToHex(plaintext),
                ad_hex: bytesToHex(aad),
                ciphertext_inner_hex: bytesToHex(ct.toBytes()),
            };
            writeFileSync(CROSS_PATH, JSON.stringify(cross, null, 2) + "\n");
        }
        const r = cross.typescript_randomized;
        const ct = xwing.Ciphertext.fromHex(r.ciphertext_inner_hex).unwrapOrThrow("parse");
        const pt = xwing.decryptSync(dk, ct, hexToBytes(r.ad_hex));
        expect(pt.isOk).toBe(true);
        expect(bytesToHex(pt.okValue!)).toBe(r.plaintext_hex);
    });
});

describe("X-Wing PKE", () => {
    it("round-trips with AD; wrong AD, tamper and wrong key fail", async () => {
        const { encryptionKey, decryptionKey } = await xwing.keygen();
        const ct = await xwing.encrypt({ encryptionKey, plaintext: utf8("hello x-wing"), aad: utf8("A") });
        expect((await xwing.decrypt(decryptionKey, ct, utf8("A"))).okValue).toEqual(utf8("hello x-wing"));
        expect((await xwing.decrypt(decryptionKey, ct, utf8("B"))).isOk).toBe(false);
        expect((await xwing.decrypt(decryptionKey, ct)).isOk).toBe(false);

        for (const i of [0, 1087, 1088, 1119]) {
            const bad = new xwing.Ciphertext(Uint8Array.from(ct.kemCt), ct.aeadCt);
            bad.kemCt[i] ^= 1;
            expect((await xwing.decrypt(decryptionKey, bad, utf8("A"))).isOk).toBe(false);
        }
        const badAead = new xwing.Ciphertext(ct.kemCt, Uint8Array.from(ct.aeadCt));
        badAead.aeadCt[0] ^= 1;
        expect((await xwing.decrypt(decryptionKey, badAead, utf8("A"))).isOk).toBe(false);

        const other = await xwing.keygen();
        expect((await xwing.decrypt(other.decryptionKey, ct, utf8("A"))).isOk).toBe(false);
    });

    it("derand is deterministic; randomized is not", async () => {
        const { encryptionKey } = xwing.keygenFromSeed(new Uint8Array(32).fill(7));
        const eseed = new Uint8Array(64).fill(9);
        const a = xwing.encryptDerand({ encryptionKey, plaintext: utf8("s"), aad: utf8("ad"), eseed });
        const b = xwing.encryptDerand({ encryptionKey, plaintext: utf8("s"), aad: utf8("ad"), eseed });
        expect(a.toHex()).toBe(b.toHex());
        const r1 = await xwing.encrypt({ encryptionKey, plaintext: utf8("s") });
        const r2 = await xwing.encrypt({ encryptionKey, plaintext: utf8("s") });
        expect(r1.toHex()).not.toBe(r2.toHex());
        expect(() => xwing.encryptDerand({ encryptionKey, plaintext: utf8("s"), eseed: new Uint8Array(63) })).toThrow();
    });

    it("validates BCS layout and lengths", () => {
        const { encryptionKey, decryptionKey } = xwing.keygenFromSeed(hexToBytes(cross.seed));
        const ekb = encryptionKey.toBytes();
        expect(ekb.length).toBe(2 + 1216);
        expect(Array.from(ekb.subarray(0, 2))).toEqual([0xc0, 0x09]);
        expect(xwing.EncryptionKey.fromBytes(new Uint8Array([...ekb, 0])).isOk).toBe(false);
        // ML-KEM modulus check (coefficient 0xfff >= q).
        const badPk = Uint8Array.from(encryptionKey.pk);
        badPk[0] = 0xff;
        badPk[1] |= 0x0f;
        expect(() => new xwing.EncryptionKey(badPk)).toThrow();
        expect(() => new xwing.EncryptionKey(new Uint8Array(1215))).toThrow();
        expect(decryptionKey.toBytes().length).toBe(33);
        expect(() => new xwing.DecryptionKey(new Uint8Array(31))).toThrow();

        const ctb = hexToBytes(cross.derand_cases[0].ciphertext_inner_hex);
        expect(ctb.length).toBe(2 + 1120 + 1 + 16);
        expect(Array.from(ctb.subarray(0, 2))).toEqual([0xe0, 0x08]);
        expect(xwing.Ciphertext.fromBytes(new Uint8Array([...ctb, 0])).isOk).toBe(false);
        expect(() => new xwing.Ciphertext(new Uint8Array(1119), new Uint8Array(16))).toThrow();
        expect(() => new xwing.Ciphertext(new Uint8Array(1120), new Uint8Array(15))).toThrow();
    });
});

describe("pke outer enum, scheme 2", () => {
    it("parses [0x02 || inner] and decrypts through the generic API", async () => {
        const ekOuter = hexToBytes("02" + cross.encryption_key_inner_hex);
        const ek = pke.EncryptionKey.fromBytes(ekOuter).unwrapOrThrow("ek");
        expect(ek.scheme).toBe(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305);
        expect(bytesToHex(ek.toBytes())).toBe(bytesToHex(ekOuter));

        const dk = pke.DecryptionKey.fromHex("02" + cross.decryption_key_inner_hex).unwrapOrThrow("dk");
        expect(bytesToHex((await pke.deriveEncryptionKey(dk)).toBytes())).toBe(bytesToHex(ekOuter));

        const c = cross.derand_cases[1];
        const ct = pke.Ciphertext.fromHex("02" + c.ciphertext_inner_hex).unwrapOrThrow("ct");
        const ok = await pke.decrypt({ decryptionKey: dk, ciphertext: ct, aad: hexToBytes(c.ad_hex) });
        expect(bytesToHex(ok.okValue!)).toBe(c.plaintext_hex);
        expect((await pke.decrypt({ decryptionKey: dk, ciphertext: ct })).isOk).toBe(false);

        const fresh = await pke.encrypt({ encryptionKey: ek, plaintext: utf8("generic"), aad: utf8("x") });
        expect(fresh.toBytes()[0]).toBe(2);
        expect((await pke.decrypt({ decryptionKey: dk, ciphertext: fresh, aad: utf8("x") })).okValue).toEqual(utf8("generic"));
    });

    it("keygen(2) works and legacy schemes reject AD", async () => {
        const kp = await pke.keygen(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305);
        expect(kp.encryptionKey.toBytes().length).toBe(1 + 2 + 1216);
        const legacy = await pke.keygen();
        await expect(pke.encrypt({ encryptionKey: legacy.encryptionKey, plaintext: utf8("m"), aad: utf8("x") })).rejects.toThrow();
        const ct = await pke.encrypt({ encryptionKey: legacy.encryptionKey, plaintext: utf8("m") });
        expect((await pke.decrypt({ decryptionKey: legacy.decryptionKey, ciphertext: ct })).okValue).toEqual(utf8("m"));
    });
});
