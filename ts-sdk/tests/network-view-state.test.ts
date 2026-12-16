// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

// `ace::network_view::StateView` (the BCS of `<version>::network::state_view_bcs()`), parsed from
// bytes laid out by hand field by field.

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { AccountAddress, Serializer } from "@aptos-labs/ts-sdk";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

import { StateView } from "../src/network-view";

const fx = JSON.parse(readFileSync(resolve(__dirname, "../../test-fixtures/pq-prf-wire-v1.json"), "utf8")) as {
    epoch_ek_bcs_hex: string;
};
const addr = (b: string) => AccountAddress.fromString("0x" + b.repeat(32));
const VERSION = addr("0b"), NEXT = addr("0c"), NODE_A = addr("a1"), NODE_B = addr("b2");
const KID = addr("d1"), SESSION = addr("d2"), EC = addr("e1"), VOTING = addr("f1"), ATTEMPT = addr("e2");

function epochSpec(s: Serializer, variant: number): void {
    s.serializeU8(variant); // 0 = V1
    NEXT.serialize(s); // version
    s.serializeU8(2); NODE_A.serialize(s); NODE_B.serialize(s); // nodes
    s.serializeU64(120); // epoch_duration_secs
    s.serializeU8(1); KID.serialize(s); // secrets_to_retain
    s.serializeU8(1); s.serializeU64(16); s.serializeStr("new"); // new_secrets
}

/** version ‖ successor ‖ epoch ‖ start ‖ duration ‖ nodes ‖ secrets ‖ epoch_change ‖
 *  previous_epoch_change ‖ proposals ‖ epoch_change_info. */
function stateViewBytes(opts: { specVariant?: number; infoOptionLen?: number } = {}): Uint8Array {
    const s = new Serializer();
    VERSION.serialize(s);
    AccountAddress.ZERO.serialize(s); // successor: none
    s.serializeU64(7);
    s.serializeU64(1_000);
    s.serializeU64(60_000_000);
    s.serializeU8(2); // nodes
    NODE_A.serialize(s); s.serializeStr("http://a"); s.serializeU8(1); s.serializeFixedBytes(hexToBytes(fx.epoch_ek_bcs_hex));
    NODE_B.serialize(s); s.serializeStr("http://b"); s.serializeU8(0);
    s.serializeU8(1); // secrets
    KID.serialize(s); SESSION.serialize(s); s.serializeU64(16); s.serializeStr("pq");
    EC.serialize(s);
    AccountAddress.ZERO.serialize(s); // previous_epoch_change: none
    s.serializeU8(2); // proposals: [some, none]
    s.serializeU8(1); epochSpec(s, opts.specVariant ?? 0); s.serializeStr("switch"); s.serializeU64(7); VOTING.serialize(s);
    s.serializeU8(2); s.serializeBool(true); s.serializeBool(false); s.serializeBool(false);
    s.serializeU8(0);
    s.serializeU8(opts.infoOptionLen ?? 1); // epoch_change_info: some
    s.serializeU8(1); s.serializeU64(0); // triggering_proposal_idx: some(0)
    ATTEMPT.serialize(s);
    s.serializeU8(1); NODE_A.serialize(s); // nxt_nodes
    NEXT.serialize(s); // next_version
    s.serializeBool(true); s.serializeBool(false); // requires_pq_keys, failed
    return s.toUint8Array();
}

describe("networkView.StateView", () => {
    it("parses every field", () => {
        const v = StateView.fromBytes(stateViewBytes());
        expect([v.version.equals(VERSION), v.successor, v.epoch]).toEqual([true, undefined, 7]);
        expect([v.epochStartTimeMicros, v.epochDurationMicros]).toEqual([1_000n, 60_000_000n]);
        expect(v.nodes.map((n) => [n.addr.toStringLong(), n.endpoint])).toEqual([
            [NODE_A.toStringLong(), "http://a"], [NODE_B.toStringLong(), "http://b"],
        ]);
        expect(bytesToHex(v.nodes[0]!.epochKey!.toBytes())).toBe(fx.epoch_ek_bcs_hex);
        expect(v.nodes[1]!.epochKey).toBeUndefined();
        expect(v.findSecret(KID)?.session.equals(SESSION)).toBe(true);
        expect([v.secrets[0]!.expectedUsage, v.secrets[0]!.note]).toEqual([16n, "pq"]);
        expect([v.epochChange?.equals(EC), v.previousEpochChange]).toEqual([true, undefined]);
        expect(v.nodeIndex(NODE_B)).toBe(1);
    });

    it("parses proposals and the running epoch change", () => {
        const v = StateView.fromBytes(stateViewBytes());
        const [{ slot, proposal }] = v.activeProposals();
        expect(slot).toBe(0);
        expect(v.proposals[1]).toBeUndefined();
        expect([proposal!.description, proposal!.targetEpoch, proposal!.votes, proposal!.votingPassed])
            .toEqual(["switch", 7, [true, false], false]);
        expect(proposal!.votingSession.equals(VOTING)).toBe(true);
        const spec = proposal!.epochSpec;
        expect([spec.version.equals(NEXT), spec.nodes.length, spec.epochDurationSecs]).toEqual([true, 2, 120n]);
        expect(spec.secretsToRetain[0]!.equals(KID)).toBe(true);
        expect([spec.newSecrets[0]!.expectedUsage, spec.newSecrets[0]!.note]).toEqual([16n, "new"]);
        const ec = v.epochChangeInfo!;
        expect([v.isEpochChanging(), ec.triggeringProposalIdx, ec.requiresPqKeys, ec.failed]).toEqual([true, 0, true, false]);
        expect([ec.sessionAddr.equals(ATTEMPT), ec.nextVersion.equals(NEXT), ec.nxtNodes.length]).toEqual([true, true, 1]);
    });

    it("rejects trailing bytes, a bad option length and an unknown spec variant", () => {
        const bytes = stateViewBytes();
        expect(() => StateView.fromBytes(new Uint8Array([...bytes, 0]))).toThrow(/trailing bytes/);
        expect(() => StateView.fromBytes(stateViewBytes({ infoOptionLen: 2 }))).toThrow(/option length must be 0 or 1, got 2/);
        expect(() => StateView.fromBytes(stateViewBytes({ specVariant: 1 }))).toThrow(/EpochSpec: unknown variant 1/);
    });
});
