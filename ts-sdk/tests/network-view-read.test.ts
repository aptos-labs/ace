// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

// `networkView.fetchStateView`: core → version → state view, against a fake fullnode.

import { describe, expect, it } from "vitest";
import { AccountAddress, Aptos, Serializer } from "@aptos-labs/ts-sdk";
import { bytesToHex } from "@noble/hashes/utils";

import { Handoff, fetchStateView, fetchVersionStateView } from "../src/network-view";

const addr = (b: string) => AccountAddress.fromString("0x" + b.repeat(32));
const CORE = addr("c0"), V1 = addr("01"), V2 = addr("02");

/** A minimal state view of `version` with `successor` (0x0: none) and no nodes. */
function viewHex(version: AccountAddress, successor: AccountAddress): string {
    const s = new Serializer();
    version.serialize(s);
    successor.serialize(s);
    [4, 0, 30_000_000].forEach((v) => s.serializeU64(v));
    s.serializeU8(0); s.serializeU8(0); // nodes, secrets
    AccountAddress.ZERO.serialize(s); AccountAddress.ZERO.serialize(s);
    s.serializeU8(0); s.serializeU8(0); // proposals, epoch_change_info
    return "0x" + bytesToHex(s.toUint8Array());
}

/** A fake fullnode whose `core::current` answers `currents` in turn. */
function fakeAptos(currents: AccountAddress[], views: Map<string, string | Error>, active = true): Aptos {
    let reads = 0;
    const view = async ({ payload }: { payload: { function: string } }) => {
        const [module, fn] = payload.function.split("::").slice(1);
        const at = payload.function.split("::")[0]!;
        if (`${module}::${fn}` === "core::current") return [currents[Math.min(reads++, currents.length - 1)]!.toStringLong()];
        if (`${module}::${fn}` === "network::is_active") return [active];
        const v = views.get(at);
        if (v instanceof Error) throw v;
        return [v];
    };
    return { view } as unknown as Aptos;
}

describe("networkView.fetchStateView", () => {
    it("reads the version the core names", async () => {
        const v = await fetchStateView(fakeAptos([V1], new Map([[V1.toStringLong(), viewHex(V1, AccountAddress.ZERO)]])), CORE);
        expect([v.version.equals(V1), v.successor, v.epoch]).toEqual([true, undefined, 4]);
    });

    it("reads the core again when the version handed over in between", async () => {
        const views = new Map([[V1.toStringLong(), viewHex(V1, V2)], [V2.toStringLong(), viewHex(V2, AccountAddress.ZERO)]]);
        const v = await fetchStateView(fakeAptos([V1, V2], views), CORE);
        expect(v.version.equals(V2)).toBe(true);
        await expect(fetchStateView(fakeAptos([V1], views), CORE)).rejects.toThrow(/kept moving/);
    });

    it("reads the handoff while the version awaits activation", async () => {
        const nodes = [addr("a1"), addr("a2"), addr("a3"), addr("a4")];
        const handoff = new Handoff(7, 5n, 30_000_000n, nodes, nodes.map((_, i) => `http://n${i}`), addr("ec"),
            nodes.map(() => undefined), addr("eb"), []);
        const views = new Map<string, string | Error>([
            [V2.toStringLong(), new Error("abort 0x30001")],
            [CORE.toStringLong(), "0x" + bytesToHex(handoff.toBytes())],
        ]);
        const v = await fetchStateView(fakeAptos([V2], views, false), CORE);
        expect([v.version.equals(V2), v.successor, v.epoch, v.epochChange?.equals(addr("ec"))]).toEqual([true, undefined, 7, true]);
        expect([v.nodes[3]!.endpoint, v.proposals.length, v.epochChangeInfo]).toEqual(["http://n3", 4, undefined]);
        await expect(fetchVersionStateView(fakeAptos([V2], views, false), V2)).rejects.toThrow(/has not been activated yet/);
        await expect(fetchStateView(fakeAptos([V2], views, true), CORE)).rejects.toThrow(/abort 0x30001/);
    });

    it("says when the core is not initialized yet", async () => {
        const view = async ({ payload }: { payload: { function: string } }) => {
            if (payload.function.endsWith("::core::initialized")) return [false];
            throw new Error("abort 0x30004");
        };
        await expect(fetchStateView({ view } as unknown as Aptos, CORE)).rejects.toThrow(/has not been initialized yet/);
    });
});
