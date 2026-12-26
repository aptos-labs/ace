// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress, Deserializer, Serializer } from "@aptos-labs/ts-sdk";
import { SecretRequest } from "../network";
import { deserializeVariant, deserializeVector, parseAll, serializeVector } from "./bcs";
import { serializeSecretRequest } from "./secret";

const VARIANT_V1 = 0;

/**
 * Mirrors `ace::epoch_spec::EpochSpec::V1`, the content of a proposal: what the next epoch should
 * be. BCS enum: ULEB128 variant index (0), then the fields. `network::new_proposal` takes these
 * bytes.
 *
 * `version` is the version that runs the network from the next epoch on: the current version's
 * address to stay, another version's address to hand over to it at the end of the epoch change.
 * There are no thresholds: the vote quorum is n - f of the current committee and the secrets'
 * threshold f + 1, f = floor((n - 1) / 3).
 */
export class EpochSpec {
    constructor(
        readonly version: AccountAddress,
        readonly nodes: AccountAddress[],
        readonly epochDurationSecs: bigint,
        /** Keypair ids of current secrets to keep. */
        readonly secretsToRetain: AccountAddress[],
        readonly newSecrets: SecretRequest[],
    ) {}

    static deserialize(d: Deserializer): EpochSpec {
        deserializeVariant(d, VARIANT_V1, "EpochSpec");
        const version = AccountAddress.deserialize(d);
        const nodes = deserializeVector(d, (d) => AccountAddress.deserialize(d));
        const epochDurationSecs = d.deserializeU64();
        const secretsToRetain = deserializeVector(d, (d) => AccountAddress.deserialize(d));
        const newSecrets = deserializeVector(d, (d) => SecretRequest.deserialize(d));
        return new EpochSpec(version, nodes, epochDurationSecs, secretsToRetain, newSecrets);
    }

    static fromBytes(bytes: Uint8Array): EpochSpec {
        return parseAll(bytes, (d) => EpochSpec.deserialize(d), "EpochSpec");
    }

    serialize(s: Serializer): void {
        s.serializeU32AsUleb128(VARIANT_V1);
        this.version.serialize(s);
        serializeVector(s, this.nodes, (s, a) => a.serialize(s));
        s.serializeU64(this.epochDurationSecs);
        serializeVector(s, this.secretsToRetain, (s, a) => a.serialize(s));
        serializeVector(s, this.newSecrets, serializeSecretRequest);
    }

    toBytes(): Uint8Array {
        const s = new Serializer();
        this.serialize(s);
        return s.toUint8Array();
    }
}
