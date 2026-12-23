// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress, Deserializer, Serializer } from "@aptos-labs/ts-sdk";
import * as pke from "../pke";
import {
    deserializeAddressOrNone,
    deserializeOption,
    deserializeVariant,
    deserializeVector,
    parseAll,
    serializeAddressOrNone,
    serializeOption,
    serializeVector,
} from "./bcs";
import { Secret } from "./secret";

const VARIANT_V1 = 0;

function deserializeEncKey(d: Deserializer): pke.EncryptionKey {
    return pke.EncryptionKey.deserialize(d).unwrapOrThrow("Handoff: epoch key");
}

/**
 * Mirrors `ace::handoff::Handoff::V1`: what a version hands to its successor through the core
 * (`ace_core::core::handoff()`), and the genesis state an operator writes at
 * `core::initialize`. BCS enum: ULEB128 variant index (0), then the fields.
 *
 * `endpoints[i]` and `epochKeys[i]` are what `nodes[i]` registered with `epochChange` (at
 * genesis: the operator's endpoints, no keys); undefined where it did not register. An undefined
 * `epochChange` or `previousEpochChange` stands for `@0x0` (none).
 */
export class Handoff {
    constructor(
        readonly epoch: number,
        readonly epochStartTimeMicros: bigint,
        readonly epochDurationMicros: bigint,
        readonly nodes: AccountAddress[],
        readonly endpoints: (string | undefined)[],
        readonly epochChange: AccountAddress | undefined,
        readonly epochKeys: (pke.EncryptionKey | undefined)[],
        readonly previousEpochChange: AccountAddress | undefined,
        readonly secrets: Secret[],
    ) {}

    /**
     * The genesis handoff: epoch 0 starting at `startTimeMicros` (`network::activate` clamps it
     * to its own time), no epoch change, no epoch keys, no secrets.
     */
    static genesis(args: {
        nodes: AccountAddress[];
        endpoints: string[];
        epochDurationSecs: number | bigint;
        startTimeMicros: bigint;
    }): Handoff {
        if (args.endpoints.length !== args.nodes.length) {
            throw new Error(`Handoff.genesis: ${args.nodes.length} nodes but ${args.endpoints.length} endpoints`);
        }
        const durationMicros = BigInt(args.epochDurationSecs) * 1_000_000n;
        const keys = args.nodes.map(() => undefined);
        return new Handoff(0, args.startTimeMicros, durationMicros, args.nodes, args.endpoints, undefined, keys, undefined, []);
    }

    static deserialize(d: Deserializer): Handoff {
        deserializeVariant(d, VARIANT_V1, "Handoff");
        const epoch = Number(d.deserializeU64());
        const start = d.deserializeU64();
        const duration = d.deserializeU64();
        const nodes = deserializeVector(d, (d) => AccountAddress.deserialize(d));
        const endpoints = deserializeVector(d, (d) => deserializeOption(d, (d) => d.deserializeStr(), "Handoff.endpoints"));
        const epochChange = deserializeAddressOrNone(d);
        const keys = deserializeVector(d, (d) => deserializeOption(d, deserializeEncKey, "Handoff.epoch_keys"));
        const previous = deserializeAddressOrNone(d);
        const secrets = deserializeVector(d, (d) => Secret.deserialize(d));
        return new Handoff(epoch, start, duration, nodes, endpoints, epochChange, keys, previous, secrets);
    }

    static fromBytes(bytes: Uint8Array): Handoff {
        return parseAll(bytes, (d) => Handoff.deserialize(d), "Handoff");
    }

    serialize(s: Serializer): void {
        s.serializeU32AsUleb128(VARIANT_V1);
        s.serializeU64(this.epoch);
        s.serializeU64(this.epochStartTimeMicros);
        s.serializeU64(this.epochDurationMicros);
        serializeVector(s, this.nodes, (s, a) => a.serialize(s));
        serializeVector(s, this.endpoints, (s, e) => serializeOption(s, e, (s, e) => s.serializeStr(e)));
        serializeAddressOrNone(s, this.epochChange);
        serializeVector(s, this.epochKeys, (s, k) => serializeOption(s, k, (s, k) => k.serialize(s)));
        serializeAddressOrNone(s, this.previousEpochChange);
        serializeVector(s, this.secrets, (s, secret) => secret.serialize(s));
    }

    toBytes(): Uint8Array {
        const s = new Serializer();
        this.serialize(s);
        return s.toUint8Array();
    }
}
