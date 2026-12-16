// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress, Deserializer, Serializer } from "@aptos-labs/ts-sdk";
import { sha3_256 } from "@noble/hashes/sha3";

import * as pke from "../pke";
import { ContractID } from "../_internal/common";

export const REQUEST_AD_DST = new TextEncoder().encode("ACE-PQPRF-v1/request");
export const RESPONSE_AD_DST = new TextEncoder().encode("ACE-PQPRF-v1/response");
/** Separator at the front of the derivation input `x` (wire-formats.md §3.3). */
export const DERIVATION_INPUT_DST = "ACE-PQPRF-v1/input";

export function concat(...parts: Uint8Array[]): Uint8Array {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) {
        out.set(p, o);
        o += p.length;
    }
    return out;
}

/** Request associated data: `"ACE-PQPRF-v1/request" ‖ epoch_change` (32 bytes). */
export function requestAd(epochChange: AccountAddress): Uint8Array {
    return concat(REQUEST_AD_DST, epochChange.toUint8Array());
}

/**
 * The body of `WorkerRequest::PqPrf` (variant 4, wire-formats.md §3.3). `proof` is opaque to ACE:
 * every node passes `(label, BCS(responseEncKey), proof)` to the app's `on_ace_prf_request` view
 * and serves only on `true`.
 */
export class PqPrfRequestPayload {
    keypairId: AccountAddress;
    /** `epoch_change` of the version's `network::state_view_bcs` when the request was built: the
     *  epoch-change id (address of the attempt's `epoch_change` session) whose worker keys
     *  encrypt the request. */
    epochChange: AccountAddress;
    contractId: ContractID;
    label: Uint8Array;
    /** Must be an X-Wing key. */
    responseEncKey: pke.EncryptionKey;
    proof: Uint8Array;

    constructor(args: {
        keypairId: AccountAddress;
        epochChange: AccountAddress;
        contractId: ContractID;
        label: Uint8Array;
        responseEncKey: pke.EncryptionKey;
        proof: Uint8Array;
    }) {
        this.keypairId = args.keypairId;
        this.epochChange = args.epochChange;
        this.contractId = args.contractId;
        this.label = args.label;
        this.responseEncKey = args.responseEncKey;
        this.proof = args.proof;
    }

    serialize(serializer: Serializer): void {
        this.keypairId.serialize(serializer);
        this.epochChange.serialize(serializer);
        this.contractId.serialize(serializer);
        serializer.serializeBytes(this.label);
        this.responseEncKey.serialize(serializer);
        serializer.serializeBytes(this.proof);
    }

    toBytes(): Uint8Array {
        const serializer = new Serializer();
        this.serialize(serializer);
        return serializer.toUint8Array();
    }

    static deserialize(deserializer: Deserializer): PqPrfRequestPayload {
        const keypairId = AccountAddress.deserialize(deserializer);
        const epochChange = AccountAddress.deserialize(deserializer);
        const contractId = ContractID.deserialize(deserializer)
            .unwrapOrThrow("PqPrfRequestPayload.deserialize: contractId");
        const label = deserializer.deserializeBytes();
        const responseEncKey = pke.EncryptionKey.deserialize(deserializer)
            .unwrapOrThrow("PqPrfRequestPayload.deserialize: responseEncKey");
        const proof = deserializer.deserializeBytes();
        return new PqPrfRequestPayload({ keypairId, epochChange, contractId, label, responseEncKey, proof });
    }

    static fromBytes(bytes: Uint8Array): PqPrfRequestPayload {
        const deserializer = new Deserializer(bytes);
        const payload = PqPrfRequestPayload.deserialize(deserializer);
        if (deserializer.remaining() !== 0) throw new Error("PqPrfRequestPayload.fromBytes: trailing bytes");
        return payload;
    }

    /** `x = BCS("ACE-PQPRF-v1/input") ‖ keypair_id ‖ BCS(contract_id) ‖ BCS(label)`. */
    derivationInput(): Uint8Array {
        const serializer = new Serializer();
        serializer.serializeStr(DERIVATION_INPUT_DST);
        this.keypairId.serialize(serializer);
        this.contractId.serialize(serializer);
        serializer.serializeBytes(this.label);
        return serializer.toUint8Array();
    }

    /** Response associated data: `"ACE-PQPRF-v1/response" ‖ SHA3-256(BCS(payload))`. */
    responseAd(): Uint8Array {
        return concat(RESPONSE_AD_DST, sha3_256(this.toBytes()));
    }
}
