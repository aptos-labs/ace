// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress, Deserializer, Serializer } from "@aptos-labs/ts-sdk";
import { sha3_256 } from "@noble/hashes/sha3";

import * as pke from "../pke";
import { ContractID } from "../_internal/common";
import { AptosAccountSignatureProof } from "../vrf-for-aptos";

export const REQUEST_AD_DST = new TextEncoder().encode("ACE-PQPRF-v1/request");
export const RESPONSE_AD_DST = new TextEncoder().encode("ACE-PQPRF-v1/response");
/** Same input domain as the threshold VRF (wire-formats.md §3.4). */
export const DERIVATION_INPUT_DST = "ace.threshold-vrf.input.v1";
const WEBAUTHN_DST = new TextEncoder().encode("ACE::PqPrfRequestPayload");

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

export class PqPrfRequestPayload {
    keypairId: AccountAddress;
    /** `epoch_change` of the version's `network::state_view_bcs` when the request was built: the
     *  epoch-change id (address of the attempt's `epoch_change` session) whose worker keys
     *  encrypt the request. */
    epochChange: AccountAddress;
    contractId: ContractID;
    label: Uint8Array;
    accountAddress: AccountAddress;
    /** Must be an X-Wing key. */
    responseEncKey: pke.EncryptionKey;

    constructor(args: {
        keypairId: AccountAddress;
        epochChange: AccountAddress;
        contractId: ContractID;
        label: Uint8Array;
        accountAddress: AccountAddress;
        responseEncKey: pke.EncryptionKey;
    }) {
        this.keypairId = args.keypairId;
        this.epochChange = args.epochChange;
        this.contractId = args.contractId;
        this.label = args.label;
        this.accountAddress = args.accountAddress;
        this.responseEncKey = args.responseEncKey;
    }

    serialize(serializer: Serializer): void {
        this.keypairId.serialize(serializer);
        this.epochChange.serialize(serializer);
        this.contractId.serialize(serializer);
        serializer.serializeBytes(this.label);
        this.accountAddress.serialize(serializer);
        this.responseEncKey.serialize(serializer);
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
        const accountAddress = AccountAddress.deserialize(deserializer);
        const responseEncKey = pke.EncryptionKey.deserialize(deserializer)
            .unwrapOrThrow("PqPrfRequestPayload.deserialize: responseEncKey");
        return new PqPrfRequestPayload({ keypairId, epochChange, contractId, label, accountAddress, responseEncKey });
    }

    static fromBytes(bytes: Uint8Array): PqPrfRequestPayload {
        const deserializer = new Deserializer(bytes);
        const payload = PqPrfRequestPayload.deserialize(deserializer);
        if (deserializer.remaining() !== 0) throw new Error("PqPrfRequestPayload.fromBytes: trailing bytes");
        return payload;
    }

    /** `SHA3-256( SHA3-256("ACE::PqPrfRequestPayload") ‖ BCS(payload) )`. */
    toWebAuthnChallenge(): Uint8Array {
        return sha3_256(concat(sha3_256(WEBAUTHN_DST), this.toBytes()));
    }

    /** `x = BCS("ace.threshold-vrf.input.v1") ‖ keypair_id ‖ BCS(contract_id) ‖ account ‖ BCS(label)`. */
    derivationInput(): Uint8Array {
        const serializer = new Serializer();
        serializer.serializeStr(DERIVATION_INPUT_DST);
        this.keypairId.serialize(serializer);
        this.contractId.serialize(serializer);
        this.accountAddress.serialize(serializer);
        serializer.serializeBytes(this.label);
        return serializer.toUint8Array();
    }

    /** Response associated data: `"ACE-PQPRF-v1/response" ‖ SHA3-256(BCS(payload))`. */
    responseAd(): Uint8Array {
        return concat(RESPONSE_AD_DST, sha3_256(this.toBytes()));
    }
}

export class PqPrfRequest {
    payload: PqPrfRequestPayload;
    authProof: AptosAccountSignatureProof;

    constructor(args: { payload: PqPrfRequestPayload; authProof: AptosAccountSignatureProof }) {
        this.payload = args.payload;
        this.authProof = args.authProof;
    }

    serialize(serializer: Serializer): void {
        this.payload.serialize(serializer);
        this.authProof.serialize(serializer);
    }

    toBytes(): Uint8Array {
        const serializer = new Serializer();
        this.serialize(serializer);
        return serializer.toUint8Array();
    }
}
