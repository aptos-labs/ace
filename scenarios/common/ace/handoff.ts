// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** `ace::handoff::Handoff`: the genesis state the operator writes at `core::initialize`. */

import { AccountAddress, Serializer } from '@aptos-labs/ts-sdk';

import { serializeAddresses } from './epoch-spec';

export interface GenesisHandoff {
    nodes: AccountAddress[];
    /** endpoints[i]: nodes[i]'s endpoint for epoch 0 (the operator's list; later epochs take
     *  them from the nodes' own registrations). */
    endpoints: string[];
    /** At least 30 s (`network::MIN_EPOCH_DURATION_SECS`). */
    epochDurationSecs: bigint;
}

/**
 * BCS enum, variant 0 (`V1`): epoch 0 starting now, the committee and its endpoints (each
 * `Option<String>`, all present), no epoch change, no epoch keys, no previous epoch change, no
 * secrets. `activate` caps the start time at the chain's clock.
 */
export function genesisHandoffBcs(h: GenesisHandoff): Uint8Array {
    if (h.endpoints.length !== h.nodes.length) throw new Error('genesis handoff: one endpoint per node');
    const s = new Serializer();
    s.serializeU32AsUleb128(0);
    s.serializeU64(0n);
    s.serializeU64(BigInt(Date.now()) * 1000n);
    s.serializeU64(h.epochDurationSecs * 1_000_000n);
    serializeAddresses(s, h.nodes);
    s.serializeU32AsUleb128(h.endpoints.length);
    for (const e of h.endpoints) {
        s.serializeU32AsUleb128(1); // Option::some
        s.serializeStr(e);
    }
    AccountAddress.ZERO.serialize(s);
    s.serializeU32AsUleb128(h.nodes.length);
    for (let i = 0; i < h.nodes.length; i++) s.serializeU32AsUleb128(0); // Option::none
    AccountAddress.ZERO.serialize(s);
    s.serializeU32AsUleb128(0);
    return s.toUint8Array();
}
