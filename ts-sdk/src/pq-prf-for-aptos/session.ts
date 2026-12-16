// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import {
    AccountAddress,
    AnyPublicKey,
    AnySignature,
    PublicKey,
    Secp256r1PublicKey,
    Signature,
    WebAuthnSignature,
} from "@aptos-labs/ts-sdk";
import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";

import * as pke from "../pke";
import * as pilvi from "../pilvi";
import { AceDeployment, ContractID, WorkerRequest } from "../_internal/common";
import type * as networkView from "../network-view";
import { AptosAccountSignatureProof } from "../vrf-for-aptos";
import { fetchStateView, requestEpochChange } from "./chain";
import { collectAndDecode, decodeFailure } from "./decode";
import { encryptRequest, openResponse } from "./envelope";
import { concat, PqPrfRequest, PqPrfRequestPayload } from "./payload";

const WORKER_TIMEOUT_MS = 8000;

export interface RequestToSignArgs {
    aceDeployment: AceDeployment;
    keypairId: AccountAddress;
    contractId: ContractID;
    label: Uint8Array;
    accountAddress: AccountAddress;
    /** Custom `fetch` for the worker requests (proxies, tests). Defaults to the global `fetch`. */
    fetch?: typeof globalThis.fetch;
}

export class DerivationSession {
    aceDeployment: AceDeployment;
    keypairId: AccountAddress;
    contractId: ContractID;
    label: Uint8Array;
    accountAddress: AccountAddress;
    responseEncryptionKey: pke.EncryptionKey;
    responseDecryptionKey: pke.DecryptionKey;
    /** The snapshot the request was built from: committee, endpoints and epoch keys. */
    stateView: networkView.StateView | undefined;
    epochChange: AccountAddress | undefined;
    payload: PqPrfRequestPayload | undefined;
    message: string | undefined;
    private readonly fetchImpl: typeof globalThis.fetch;

    private constructor(args: RequestToSignArgs & {
        responseEncryptionKey: pke.EncryptionKey;
        responseDecryptionKey: pke.DecryptionKey;
    }) {
        this.aceDeployment = args.aceDeployment;
        this.keypairId = args.keypairId;
        this.contractId = args.contractId;
        this.label = args.label;
        this.accountAddress = args.accountAddress;
        this.responseEncryptionKey = args.responseEncryptionKey;
        this.responseDecryptionKey = args.responseDecryptionKey;
        this.fetchImpl = args.fetch ?? ((input, init) => globalThis.fetch(input, init));
    }

    /** A session with a fresh X-Wing response key (one per derivation session). */
    static async create(args: RequestToSignArgs): Promise<DerivationSession> {
        const { encryptionKey, decryptionKey } = await pke.keygen(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305);
        return new DerivationSession({ ...args, responseEncryptionKey: encryptionKey, responseDecryptionKey: decryptionKey });
    }

    private async refreshPayload(): Promise<PqPrfRequestPayload> {
        const view = await fetchStateView(this.aceDeployment);
        const epochChange = requestEpochChange(view, this.keypairId);
        const payload = new PqPrfRequestPayload({
            keypairId: this.keypairId,
            epochChange,
            contractId: this.contractId,
            label: this.label,
            accountAddress: this.accountAddress,
            responseEncKey: this.responseEncryptionKey,
        });
        this.stateView = view;
        this.epochChange = epochChange;
        this.payload = payload;
        this.message = "0x" + bytesToHex(payload.toBytes());
        return payload;
    }

    /** The message to sign: `"0x" ‖ hex(BCS(payload))`. */
    async getRequestToSign(): Promise<string> {
        const payload = await this.refreshPayload();
        return "0x" + bytesToHex(payload.toBytes());
    }

    async getRequestToSignForWebAuthn(): Promise<Uint8Array> {
        const payload = await this.refreshPayload();
        return payload.toWebAuthnChallenge();
    }

    async deriveWithSignature(args: { pubKey: PublicKey; signature: Signature; fullMessage: string }): Promise<Uint8Array> {
        const where = "ACE.PQPRF_Aptos.DerivationSession.deriveWithSignature";
        const { payload, stateView, epochChange } = this;
        if (payload === undefined || stateView === undefined || epochChange === undefined) {
            throw new Error(`${where}: call getRequestToSign() first`);
        }
        const authProof = new AptosAccountSignatureProof({
            userAddr: this.accountAddress,
            publicKey: args.pubKey,
            signature: args.signature,
            fullMessage: args.fullMessage,
        });
        const requestBytes = WorkerRequest.newPqPrf(new PqPrfRequest({ payload, authProof })).toBytes();
        const committee = pilvi.thresholdForCommittee(stateView.nodes.length);
        const collected = await collectAndDecode(
            committee,
            (slot) => this.queryWorker({ node: stateView.nodes[slot]!, slot, epochChange, payload, requestBytes }),
            (slot) => stateView.nodes[slot]!.addr.toStringLong(),
        );
        if (collected.decoded === undefined) {
            throw new Error(`${where}: ${decodeFailure(collected, committee)}`);
        }
        return pilvi.deriveOutput(collected.decoded, payload.derivationInput());
    }

    private async queryWorker(args: {
        node: networkView.NodeView;
        slot: number;
        epochChange: AccountAddress;
        payload: PqPrfRequestPayload;
        requestBytes: Uint8Array;
    }): Promise<pilvi.Partial> {
        const { node, slot, epochChange, payload, requestBytes } = args;
        const nodeAddr = node.addr.toStringLong();
        if (node.epochKey === undefined) throw new Error("no key registered for the current epoch change");
        const body = await encryptRequest({ workerPqKey: node.epochKey, epochChange, requestBytes });
        const resp = await this.post(node.endpoint, body);
        if (!resp.ok) {
            const detail = (await resp.text().catch(() => "")).trim().slice(0, 200);
            console.log(`  [PQ-PRF] worker ${nodeAddr} (${node.endpoint}): HTTP ${resp.status}${detail ? ` - ${detail}` : ""}`);
            throw new Error(`HTTP ${resp.status}${detail ? ` ${detail}` : ""}`);
        }
        const partial = await openResponse({
            bodyHex: await resp.text(),
            payload,
            responseDecryptionKey: this.responseDecryptionKey,
            slot,
        });
        console.log(`  [PQ-PRF] worker ${nodeAddr} (${node.endpoint}): partial received`);
        return partial;
    }

    private async post(endpoint: string, body: string): Promise<Response> {
        const ctrl = new AbortController();
        const tid = setTimeout(() => ctrl.abort(), WORKER_TIMEOUT_MS);
        try {
            return await this.fetchImpl(endpoint, { method: "POST", body, signal: ctrl.signal });
        } finally {
            clearTimeout(tid);
        }
    }

    async deriveWithWebAuthnAssertion(args: {
        pubKey: Secp256r1PublicKey;
        authenticatorData: Uint8Array;
        clientDataJSON: Uint8Array;
        signature: Uint8Array;
    }): Promise<Uint8Array> {
        if (this.payload === undefined) {
            throw new Error("ACE.PQPRF_Aptos.DerivationSession.deriveWithWebAuthnAssertion: call getRequestToSignForWebAuthn() first");
        }
        const sigRs = p256.Signature.fromDER(args.signature).normalizeS().toCompactRawBytes();
        const preimage = concat(args.authenticatorData, sha256(args.clientDataJSON));
        return this.deriveWithSignature({
            pubKey: new AnyPublicKey(args.pubKey),
            signature: new AnySignature(new WebAuthnSignature(sigRs, args.authenticatorData, args.clientDataJSON)),
            fullMessage: bytesToHex(preimage),
        });
    }
}

/**
 * One-shot PQ PRF derive (same shape as `VRF_Aptos.derive`): `DerivationSession.create →
 * getRequestToSign → deriveWithSignature`. Returns 32 bytes.
 */
export async function derive(args: {
    aceDeployment: AceDeployment;
    keypairId: AccountAddress;
    chainId: number;
    moduleAddr: AccountAddress;
    moduleName: string;
    label: Uint8Array;
    accountAddress: AccountAddress;
    sign: (msgToSign: string) => Promise<{ pubKey: PublicKey; signature: Signature; fullMessage: string }>;
    fetch?: typeof globalThis.fetch;
}): Promise<Uint8Array> {
    const session = await DerivationSession.create({
        aceDeployment: args.aceDeployment,
        keypairId: args.keypairId,
        contractId: ContractID.newAptos({ chainId: args.chainId, moduleAddr: args.moduleAddr, moduleName: args.moduleName }),
        label: args.label,
        accountAddress: args.accountAddress,
        fetch: args.fetch,
    });
    const message = await session.getRequestToSign();
    return session.deriveWithSignature(await args.sign(message));
}
