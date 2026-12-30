// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress } from "@aptos-labs/ts-sdk";

import * as pke from "../pke";
import * as pilvi from "../pilvi";
import { AceDeployment, ContractID, WorkerRequest } from "../_internal/common";
import type * as networkView from "../network-view";
import { fetchStateView, requestEpochChange } from "./chain";
import { collectAndDecode, decodeFailure } from "./decode";
import { PqPrfRequestPayload } from "./payload";
import { queryWorker } from "./worker";

export interface DerivationSessionArgs {
    aceDeployment: AceDeployment;
    keypairId: AccountAddress;
    contractId: ContractID;
    label: Uint8Array;
    /** Custom `fetch` for the worker requests (proxies, tests). Defaults to the global `fetch`. */
    fetch?: typeof globalThis.fetch;
}

/**
 * One derivation for `(keypairId, contractId, label)` with a fresh X-Wing response key.
 *
 * 1. `getResponseEncKey()`: the bytes every node passes to the app's
 *    `on_ace_prf_request(label, response_enc_key, proof)` view as `response_enc_key`.
 * 2. The app builds a proof that **binds those bytes** (and the label).
 * 3. `derive(proof)`: reads the network, sends the request to every node and robust-decodes
 *    the partials into 32 bytes.
 *
 * The binding in step 2 is the app's job and is required: a node sees every request it serves,
 * so if the hook accepted the proof with any response key, a node could replay it to the other
 * nodes with a key of its own and learn the output.
 */
export class DerivationSession {
    readonly aceDeployment: AceDeployment;
    readonly keypairId: AccountAddress;
    readonly contractId: ContractID;
    readonly label: Uint8Array;
    readonly responseEncryptionKey: pke.EncryptionKey;
    readonly responseDecryptionKey: pke.DecryptionKey;
    /** The snapshot the last request was built from: committee, endpoints and epoch keys. */
    stateView: networkView.StateView | undefined;
    /** The last request sent. */
    payload: PqPrfRequestPayload | undefined;
    private readonly fetchImpl: typeof globalThis.fetch;

    private constructor(args: DerivationSessionArgs & {
        responseEncryptionKey: pke.EncryptionKey;
        responseDecryptionKey: pke.DecryptionKey;
    }) {
        this.aceDeployment = args.aceDeployment;
        this.keypairId = args.keypairId;
        this.contractId = args.contractId;
        this.label = args.label;
        this.responseEncryptionKey = args.responseEncryptionKey;
        this.responseDecryptionKey = args.responseDecryptionKey;
        this.fetchImpl = args.fetch ?? ((input, init) => globalThis.fetch(input, init));
    }

    /** A session with a fresh X-Wing response key. */
    static async create(args: DerivationSessionArgs): Promise<DerivationSession> {
        const { encryptionKey, decryptionKey } = await pke.keygen(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305);
        return new DerivationSession({ ...args, responseEncryptionKey: encryptionKey, responseDecryptionKey: decryptionKey });
    }

    /**
     * `BCS(pke::EncryptionKey)` of the session's response key (`02 c0 09 ‖ 1216 B`): exactly the
     * `response_enc_key` the app's `on_ace_prf_request` view receives. The app's proof must bind it.
     */
    getResponseEncKey(): Uint8Array {
        return this.responseEncryptionKey.toBytes();
    }

    /** Derive with the app's `proof` (built over `getResponseEncKey()`). Returns 32 bytes. */
    async derive(proof: Uint8Array): Promise<Uint8Array> {
        const where = "ACE.PQPRF_Aptos.DerivationSession.derive";
        const { view, epochChange, payload } = await this.buildRequest(proof);
        const epoch = view.epoch;
        const requestBytes = WorkerRequest.newPqPrf(payload).toBytes();
        const committee = pilvi.thresholdForCommittee(view.nodes.length);
        const collected = await collectAndDecode(committee, (slot) => queryWorker({
            node: view.nodes[slot]!, slot, epoch, epochChange, payload, requestBytes,
            responseDecryptionKey: this.responseDecryptionKey,
            fetch: this.fetchImpl,
        }));
        if (collected.decoded === undefined) {
            const worker = (slot: number) => {
                const node = view.nodes[slot]!;
                return `${node.addr.toStringLong()} (${node.endpoint ?? "no endpoint"})`;
            };
            throw new Error(`${where}: ${decodeFailure(collected, committee, worker)}`);
        }
        return pilvi.deriveOutput(collected.decoded, payload.derivationInput());
    }

    /** Read the network and build the payload for the current epoch change. */
    private async buildRequest(proof: Uint8Array): Promise<{
        view: networkView.StateView;
        epochChange: AccountAddress;
        payload: PqPrfRequestPayload;
    }> {
        const view = await fetchStateView(this.aceDeployment);
        const epochChange = requestEpochChange(view, this.keypairId);
        const payload = new PqPrfRequestPayload({
            keypairId: this.keypairId,
            epochChange,
            contractId: this.contractId,
            label: this.label,
            responseEncKey: this.responseEncryptionKey,
            proof,
        });
        this.stateView = view;
        this.payload = payload;
        return { view, epochChange, payload };
    }
}

/**
 * One-shot PQ PRF derive: `DerivationSession.create`, then `prove(responseEncKey)` for the app's
 * proof over the session's response key, then `derive(proof)`. Returns 32 bytes.
 */
export async function derive(args: {
    aceDeployment: AceDeployment;
    keypairId: AccountAddress;
    chainId: number;
    moduleAddr: AccountAddress;
    moduleName: string;
    label: Uint8Array;
    /** Builds the app's proof; it must bind `responseEncKey` (see `DerivationSession`). */
    prove: (responseEncKey: Uint8Array) => Promise<Uint8Array> | Uint8Array;
    fetch?: typeof globalThis.fetch;
}): Promise<Uint8Array> {
    const session = await DerivationSession.create({
        aceDeployment: args.aceDeployment,
        keypairId: args.keypairId,
        contractId: ContractID.newAptos({ chainId: args.chainId, moduleAddr: args.moduleAddr, moduleName: args.moduleName }),
        label: args.label,
        fetch: args.fetch,
    });
    return session.derive(await args.prove(session.getResponseEncKey()));
}
