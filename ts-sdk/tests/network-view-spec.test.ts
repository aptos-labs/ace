// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

// `ace::epoch_spec::EpochSpec` (proposal bytes) and `ace::handoff::Handoff` (genesis bytes)
// against literal hex.

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { AccountAddress } from "@aptos-labs/ts-sdk";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

import { SecretRequest } from "../src/network";
import { EpochSpec, Handoff, Secret } from "../src/network-view";
import * as pke from "../src/pke";

const fx = JSON.parse(readFileSync(resolve(__dirname, "../../test-fixtures/pq-prf-wire-v1.json"), "utf8")) as {
    epoch_ek_bcs_hex: string;
};
const a = (k: number) => AccountAddress.fromString("0x" + k.toString(16).padStart(64, "0"));
const addrHex = (k: number) => k.toString(16).padStart(64, "0");
const u64 = (v: number) => bytesToHex(new Uint8Array(new BigUint64Array([BigInt(v)]).buffer));

describe("networkView.EpochSpec", () => {
    const spec = new EpochSpec(a(1), [a(2), a(3)], 30n, [a(4)], [new SecretRequest(16n, "a")]);
    // variant ‖ version ‖ nodes ‖ epoch_duration_secs ‖ secrets_to_retain ‖ new_secrets
    const golden = "00" + addrHex(1) + "02" + addrHex(2) + addrHex(3) + u64(30) + "01" + addrHex(4) + "01" + u64(16) + "0161";

    it("serializes V1 as variant 0 then the fields", () => {
        expect(bytesToHex(spec.toBytes())).toBe(golden);
    });

    it("round-trips and rejects other variants and trailing bytes", () => {
        const back = EpochSpec.fromBytes(hexToBytes(golden));
        expect(bytesToHex(back.toBytes())).toBe(golden);
        expect([back.epochDurationSecs, back.newSecrets[0]!.note]).toEqual([30n, "a"]);
        expect(() => EpochSpec.fromBytes(hexToBytes("01" + golden.slice(2)))).toThrow(/unknown variant 1/);
        expect(() => EpochSpec.fromBytes(hexToBytes(golden + "00"))).toThrow(/trailing bytes/);
    });
});

describe("networkView.Handoff", () => {
    const nodes = [1, 2, 3, 4].map(a);
    const endpoints = ["http://a", "http://b", "http://c", "http://d"];

    it("genesis: epoch 0, no epoch change, no keys, no secrets", () => {
        const h = Handoff.genesis({ nodes, endpoints, epochDurationSecs: 30, startTimeMicros: 5n });
        const golden = "00" + u64(0) + u64(5) + u64(30_000_000) +
            "04" + [1, 2, 3, 4].map(addrHex).join("") +
            "04" + endpoints.map((e) => "0108" + bytesToHex(new TextEncoder().encode(e))).join("") +
            "00".repeat(32) + "04" + "00".repeat(4) + "00".repeat(32) + "00";
        expect(bytesToHex(h.toBytes())).toBe(golden);
        expect(() => Handoff.genesis({ nodes, endpoints: endpoints.slice(1), epochDurationSecs: 30, startTimeMicros: 0n }))
            .toThrow(/4 nodes but 3 endpoints/);
    });

    it("round-trips epoch keys, the epoch changes and secrets", () => {
        const key = pke.EncryptionKey.fromBytes(hexToBytes(fx.epoch_ek_bcs_hex)).unwrapOrThrow("ek");
        const h = new Handoff(9, 1n, 60_000_000n, nodes, [endpoints[0], undefined, endpoints[2], endpoints[3]], a(0xe1),
            [key, undefined, key, undefined], a(0xe0), [new Secret(a(0xd1), a(0xd2), 16n, "pq")]);
        const back = Handoff.fromBytes(h.toBytes());
        expect(bytesToHex(back.toBytes())).toBe(bytesToHex(h.toBytes()));
        expect([back.epoch, back.epochChange?.equals(a(0xe1)), back.previousEpochChange?.equals(a(0xe0))]).toEqual([9, true, true]);
        expect(back.endpoints).toEqual(["http://a", undefined, "http://c", "http://d"]);
        expect(back.epochKeys.map((k) => k?.scheme)).toEqual([pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305, undefined, 2, undefined]);
        expect(back.secrets[0]!.keypairId.equals(a(0xd1))).toBe(true);
    });
});
