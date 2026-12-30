// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** `ace::epoch_spec::EpochSpec`: the content of a proposal (`network::new_proposal`). */

import { AccountAddress, Serializer } from '@aptos-labs/ts-sdk';

/** `secret_usage::USAGE__PILVI_DPRF_13824_Q318`: the post-quantum threshold PRF. */
export const USAGE_PQ_PRF = 16n;

export interface SecretRequest {
    expectedUsage: bigint;
    note: string;
}

export interface EpochSpec {
    /** The version that runs the network from the next epoch on: the current one to stay, another
     *  one to hand over to it when the epoch change is DONE. */
    version: AccountAddress;
    nodes: AccountAddress[];
    epochDurationSecs: bigint;
    /** Keypair ids of current secrets to keep (each is reshared to `nodes`). */
    secretsToRetain: AccountAddress[];
    newSecrets: SecretRequest[];
}

export function serializeAddresses(s: Serializer, addrs: AccountAddress[]): void {
    s.serializeU32AsUleb128(addrs.length);
    for (const a of addrs) a.serialize(s);
}

/** BCS enum: ULEB128 variant 0 (`V1`), then the fields in order. */
export function epochSpecBcs(spec: EpochSpec): Uint8Array {
    const s = new Serializer();
    s.serializeU32AsUleb128(0);
    spec.version.serialize(s);
    serializeAddresses(s, spec.nodes);
    s.serializeU64(spec.epochDurationSecs);
    serializeAddresses(s, spec.secretsToRetain);
    s.serializeU32AsUleb128(spec.newSecrets.length);
    for (const r of spec.newSecrets) {
        s.serializeU64(r.expectedUsage);
        s.serializeStr(r.note);
    }
    return s.toUint8Array();
}
