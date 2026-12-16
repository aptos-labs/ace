// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Post-quantum threshold PRF derive (`WorkerRequest::PqPrf`, docs/auditor/wire-formats.md §2.9).
 * Same request shape and authorization as the threshold VRF (`VRF_Aptos`), but:
 *
 * - each request is X-Wing-encrypted to the worker's per-epoch `pq_share_key` registered for the
 *   current epoch change (`network::pq_epoch_changes().current`, the address of the attempt's
 *   `epoch_change` session), with associated data binding that epoch-change id;
 * - each worker answers with a Pilvi partial (pilvi SPEC.md §4), X-Wing-encrypted to the
 *   session's response key with associated data binding the exact request;
 * - the client robust-decodes the partials (SPEC.md §5): a value is accepted only if some set of
 *   t + f responders has **every** t-subset reconstructing to it, with t = f + 1 and
 *   f = ⌊(n−1)/3⌋ derived from n = |cur_nodes|. Otherwise it fails; it never returns a value
 *   that up to f faulty workers could have chosen.
 *
 * Output: `SHA3-256("ACE-PQPRF-v1/KDF" ‖ V ‖ x)`, 32 bytes.
 */

import {
    AccountAddress,
    AnyPublicKey,
    AnySignature,
    Deserializer,
    PublicKey,
    Secp256r1PublicKey,
    Serializer,
    Signature,
    WebAuthnSignature,
} from "@aptos-labs/ts-sdk";
import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
import { sha3_256 } from "@noble/hashes/sha3";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

import * as pke from "../pke";
import * as pilvi from "../pilvi";
import {
    AceDeployment,
    ContractID,
    createAptos,
    getChainReader,
    NetworkState,
    WorkerRequest,
} from "../_internal/common";
import type { ChainReader } from "../_internal/discovery";
import { GROUP_SCHEME_NONE, USAGE_PILVI_DPRF_13824_Q318 } from "../network";
import { AptosAccountSignatureProof } from "../vrf-for-aptos";

export { buildAptosWalletFullMessage } from "../ibe-for-aptos/aptos-wallet-message";
export { AptosAccountSignatureProof } from "../vrf-for-aptos";

export const REQUEST_AD_DST = new TextEncoder().encode("ACE-PQPRF-v1/request");
export const RESPONSE_AD_DST = new TextEncoder().encode("ACE-PQPRF-v1/response");
/** Same input domain as the threshold VRF (wire-formats.md §2.9). */
export const DERIVATION_INPUT_DST = "ace.threshold-vrf.input.v1";
const WEBAUTHN_DST = new TextEncoder().encode("ACE::PqPrfRequestPayload");
const WORKER_TIMEOUT_MS = 8000;

function concat(...parts: Uint8Array[]): Uint8Array {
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
    /** `network::pq_epoch_changes().current` when the request was built: the epoch-change id
     *  (address of the attempt's `epoch_change` session) whose worker keys encrypt the request. */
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

/** The HTTP body of a request to one worker: `hex(BCS(Ciphertext::XWing(Enc(ek, req, ad_req))))`. */
export async function encryptRequest(args: {
    workerPqKey: pke.EncryptionKey;
    epochChange: AccountAddress;
    requestBytes: Uint8Array;
}): Promise<string> {
    if (args.workerPqKey.scheme !== pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305) {
        throw new Error(`ACE.PQPRF_Aptos: worker pq_share_key must be X-Wing, got scheme ${args.workerPqKey.scheme}`);
    }
    const ct = await pke.encrypt({
        encryptionKey: args.workerPqKey,
        plaintext: args.requestBytes,
        aad: requestAd(args.epochChange),
    });
    return ct.toHex();
}

/**
 * Open one worker's response body: decrypt under `ad_resp`, parse the partial and check that its
 * header slot is the worker's committee index (SPEC.md §4 index binding). Throws on any mismatch.
 */
export async function openResponse(args: {
    bodyHex: string;
    payload: PqPrfRequestPayload;
    responseDecryptionKey: pke.DecryptionKey;
    slot: number;
}): Promise<pilvi.Partial> {
    const ct = pke.Ciphertext.fromHex(args.bodyHex.trim()).unwrapOrThrow("response ciphertext parse");
    if (ct.scheme !== pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305) {
        throw new Error(`response must be X-Wing, got scheme ${ct.scheme}`);
    }
    const pt = (await pke.decrypt({
        decryptionKey: args.responseDecryptionKey,
        ciphertext: ct,
        aad: args.payload.responseAd(),
    })).unwrapOrThrow("response decryption");
    const { slot, partial } = pilvi.deserializePartial(pt);
    if (slot !== args.slot) throw new Error(`partial slot ${slot} != committee index ${args.slot}`);
    return partial;
}

/** PQ epoch changes in effect (each an epoch-change id; `undefined` = none). */
export interface PqEpochChanges {
    current: AccountAddress | undefined;
    previous: AccountAddress | undefined;
    pending: AccountAddress | undefined;
}

function epochChangeOrNone(value: unknown): AccountAddress | undefined {
    const addr = AccountAddress.from(value as string);
    return addr.equals(AccountAddress.ZERO) ? undefined : addr;
}

/** `network::pq_epoch_changes()` → (current, previous, pending); `@0x0` reads as `undefined`. */
export async function fetchPqEpochChanges(aceDeployment: AceDeployment): Promise<PqEpochChanges> {
    const aptos = createAptos(aceDeployment);
    const out = await aptos.view({
        payload: {
            function: `${aceDeployment.contractAddr.toStringLong()}::network::pq_epoch_changes`,
            typeArguments: [],
            functionArguments: [],
        },
    });
    return { current: epochChangeOrNone(out[0]), previous: epochChangeOrNone(out[1]), pending: epochChangeOrNone(out[2]) };
}

/** `pq_share_key::get_key_bcs(worker, epoch_change)`: the worker's X-Wing key for that epoch change. */
export async function fetchWorkerPqKey(
    aceDeployment: AceDeployment, worker: string, epochChange: AccountAddress,
): Promise<pke.EncryptionKey> {
    const aptos = createAptos(aceDeployment);
    const [hex] = await aptos.view({
        payload: {
            function: `${aceDeployment.contractAddr.toStringLong()}::pq_share_key::get_key_bcs`,
            typeArguments: [],
            functionArguments: [worker, epochChange.toStringLong()],
        },
    });
    return pke.EncryptionKey.fromBytes(hexToBytes((hex as string).replace(/^0x/, "")))
        .unwrapOrThrow(`ACE.PQPRF_Aptos: parse pq_share_key of ${worker} for epoch change ${epochChange.toStringLong()}`);
}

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
    networkState: NetworkState | undefined;
    epochChange: AccountAddress | undefined;
    payload: PqPrfRequestPayload | undefined;
    message: string | undefined;
    private reader: ChainReader | undefined;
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
        const reader = getChainReader(this.aceDeployment);
        const [networkState, epochChanges] = await Promise.all([
            reader.networkState(),
            fetchPqEpochChanges(this.aceDeployment),
        ]);
        const epochChange = epochChanges.current;
        if (epochChange === undefined) {
            throw new Error("ACE.PQPRF_Aptos: the current epoch has no PQ epoch change (no post-quantum secret yet)");
        }
        const kid = this.keypairId.toStringLong();
        const secret = networkState.secrets.find((s) => s.keypairId.toStringLong() === kid);
        if (secret === undefined) {
            throw new Error(`ACE.PQPRF_Aptos: ${kid} is not a secret of the current epoch`);
        }
        if (secret.scheme !== GROUP_SCHEME_NONE || (secret.expectedUsage & USAGE_PILVI_DPRF_13824_Q318) === 0n) {
            throw new Error(`ACE.PQPRF_Aptos: ${kid} is not a post-quantum PRF secret (scheme ${secret.scheme}, usage ${secret.expectedUsage})`);
        }
        pilvi.thresholdForCommittee(networkState.curNodes.length);
        const payload = new PqPrfRequestPayload({
            keypairId: this.keypairId,
            epochChange,
            contractId: this.contractId,
            label: this.label,
            accountAddress: this.accountAddress,
            responseEncKey: this.responseEncryptionKey,
        });
        this.reader = reader;
        this.networkState = networkState;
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
        const payload = this.payload;
        const networkState = this.networkState;
        const epochChange = this.epochChange;
        if (payload === undefined || networkState === undefined || epochChange === undefined) {
            throw new Error(`${where}: call getRequestToSign() first`);
        }
        const authProof = new AptosAccountSignatureProof({
            userAddr: this.accountAddress,
            publicKey: args.pubKey,
            signature: args.signature,
            fullMessage: args.fullMessage,
        });
        const requestBytes = WorkerRequest.newPqPrf(new PqPrfRequest({ payload, authProof })).toBytes();
        const { n, t, f } = pilvi.thresholdForCommittee(networkState.curNodes.length);
        const need = t + f;
        const x = payload.derivationInput();

        const responses: Array<{ slot: number; partial: pilvi.Partial }> = [];
        const errors: string[] = [];
        let decoded: Uint8Array | undefined;
        let triedWith = -1;
        const tryDecode = () => {
            if (decoded !== undefined || responses.length < need || responses.length === triedWith) return;
            triedWith = responses.length;
            try {
                decoded = pilvi.robustDecode(responses, n, t, f);
            } catch (e) {
                if (!(e instanceof pilvi.PilviError) || e.kind !== "NoConsistentSet") throw e;
            }
        };

        await new Promise<void>((resolve, reject) => {
            let pending = n;
            const settle = () => {
                pending--;
                if (decoded !== undefined || pending === 0) resolve();
            };
            networkState.curNodes.forEach((node, slot) => {
                const nodeAddr = node.toStringLong();
                this.queryWorker({ nodeAddr, slot, epochChange, payload, requestBytes })
                    .then((partial) => {
                        responses.push({ slot, partial });
                        // Try as soon as t + f responses are in (the common, all-honest case);
                        // otherwise once everyone has answered or failed.
                        if (responses.length === need || pending === 1) tryDecode();
                    })
                    .catch((e) => {
                        errors.push(`${nodeAddr}: ${e instanceof Error ? e.message : String(e)}`);
                        if (pending === 1) tryDecode();
                    })
                    .then(settle, reject);
            });
        });

        if (decoded === undefined) {
            tryDecode();
        }
        if (decoded === undefined) {
            const why = responses.length < need
                ? `only ${responses.length} valid responses, need ${need}`
                : `no ${need} of ${responses.length} valid responses agree on every ${t}-subset`;
            throw new Error(
                `${where}: ${why} (n=${n}, t=${t}, f=${f}); refusing to output a value` +
                (errors.length ? ` (${errors.join("; ")})` : ""),
            );
        }
        return pilvi.deriveOutput(decoded, x);
    }

    private async queryWorker(args: {
        nodeAddr: string;
        slot: number;
        epochChange: AccountAddress;
        payload: PqPrfRequestPayload;
        requestBytes: Uint8Array;
    }): Promise<pilvi.Partial> {
        const { nodeAddr, slot, epochChange, payload, requestBytes } = args;
        const [endpoint, workerPqKey] = await Promise.all([
            this.reader!.workerEndpoint(nodeAddr),
            fetchWorkerPqKey(this.aceDeployment, nodeAddr, epochChange),
        ]);
        const body = await encryptRequest({ workerPqKey, epochChange, requestBytes });
        const ctrl = new AbortController();
        const tid = setTimeout(() => ctrl.abort(), WORKER_TIMEOUT_MS);
        let resp: Response;
        try {
            resp = await this.fetchImpl(endpoint, { method: "POST", body, signal: ctrl.signal });
        } finally {
            clearTimeout(tid);
        }
        if (!resp.ok) {
            const detail = (await resp.text().catch(() => "")).trim().slice(0, 200);
            console.log(`  [PQ-PRF] worker ${nodeAddr} (${endpoint}): HTTP ${resp.status}${detail ? ` - ${detail}` : ""}`);
            throw new Error(`HTTP ${resp.status}${detail ? ` ${detail}` : ""}`);
        }
        const partial = await openResponse({
            bodyHex: await resp.text(),
            payload,
            responseDecryptionKey: this.responseDecryptionKey,
            slot,
        });
        console.log(`  [PQ-PRF] worker ${nodeAddr} (${endpoint}): partial received`);
        return partial;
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
