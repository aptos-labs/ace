// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Helpers for the post-quantum threshold PRF scenarios (`test-pq-*.ts`): per-worker state
 * stores, waiting for the PQ node agents, PQ DKG, and the `ACE.PQPRF_Aptos` derive flow
 * (optionally with a fetch wrapper that makes chosen workers misbehave).
 */

import { Account, AccountAddress } from '@aptos-labs/ts-sdk';
import * as ACE from '@aptos-labs/ace-sdk';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { CHAIN_ID, REPO_ROOT } from './config';
import {
    createAptos,
    ed25519PrivateKeyHex,
    getNetworkState,
    prepareContractsPublishScratch,
    publishMovePackage,
    rmContractsPublishScratch,
    waitFor,
} from './helpers';
import { runDkg } from './ace-network';
import { buildAptosWalletFullMessage } from './aptos-wallet-message';

async function view(aceAddr: AccountAddress, fn: string, args: string[]): Promise<any[]> {
    return createAptos().view({
        payload: {
            function: `${aceAddr.toStringLong()}::${fn}` as `${string}::${string}::${string}`,
            typeArguments: [],
            functionArguments: args,
        },
    });
}

/** A fresh root for the workers' `file://` state stores (`--state-store`). */
export function makeStateStoreDir(): string {
    return fs.mkdtempSync(path.join(os.tmpdir(), 'ace-pq-state-'));
}

/** Publish the tVRF origin-check app; its `on_ace_vrf_request` view is also the PQ PRF hook. */
export async function deployOriginContract(admin: Account): Promise<ACE.ContractID> {
    const contractRoot = path.join(REPO_ROOT, 'scenarios', 'threshold-vrf-origin', 'contract');
    const scratch = prepareContractsPublishScratch(contractRoot, admin.accountAddress.toStringLong());
    try {
        await publishMovePackage(scratch.contractsDir, ed25519PrivateKeyHex(admin));
    } finally {
        rmContractsPublishScratch(scratch);
    }
    return ACE.ContractID.newAptos({
        chainId: CHAIN_ID,
        moduleAddr: admin.accountAddress,
        moduleName: 'threshold_vrf_origin_demo',
    });
}

/**
 * Wait until every worker's PQ agent has registered a `pq_share_key` (the bootstrap key under
 * `@0x0`): `network::validate_proposal` refuses a PQ proposal naming a node without one.
 */
export async function waitForPqKeys(aceAddr: AccountAddress, workers: Account[], timeoutMs = 90_000): Promise<void> {
    await waitFor('every worker registered a pq_share_key', async () => {
        for (const w of workers) {
            const [has] = await view(aceAddr, 'pq_share_key::has_key', [w.accountAddress.toStringLong()]);
            if (has !== true) return false;
        }
        return true;
    }, timeoutMs);
}

/** An epoch-change id from a view (long hex), or `undefined` for `@0x0` (none). */
function epochChangeOrNone(value: string): string | undefined {
    const addr = AccountAddress.from(value);
    return addr.equals(AccountAddress.ZERO) ? undefined : addr.toStringLong();
}

/**
 * `network::pq_epoch_changes()` → (current, previous, pending), each an epoch-change id (the
 * address of the attempt's `epoch_change` session) or `undefined` for none.
 */
export async function pqEpochChanges(aceAddr: AccountAddress): Promise<{
    current: string | undefined; previous: string | undefined; pending: string | undefined;
}> {
    const out = await view(aceAddr, 'network::pq_epoch_changes', []);
    return { current: epochChangeOrNone(out[0]), previous: epochChangeOrNone(out[1]), pending: epochChangeOrNone(out[2]) };
}

/** Propose + approve one new PQ PRF secret and wait for it; returns its keypair id. */
export async function runPqDkg(opts: {
    approvers: Account[];
    adminAddr: string;
    adminAccountAddress: AccountAddress;
    expectedSecretsCountAfter: number;
    timeoutMs?: number;
}): Promise<AccountAddress> {
    const keypairId = await runDkg({
        approvers: opts.approvers,
        adminAddr: opts.adminAddr,
        adminAccountAddress: opts.adminAccountAddress,
        expectedSecretsCountAfter: opts.expectedSecretsCountAfter,
        primitive: ACE.network.PRIMITIVE_PILVI_DPRF_13824_Q318,
        timeoutMs: opts.timeoutMs ?? 240_000,
        label: 'PQ PRF secret',
    });
    const state = (await getNetworkState(opts.adminAccountAddress)).unwrapOrThrow('state after PQ DKG');
    const secret = state.secrets.find((s) => s.keypairId.toStringLong() === keypairId.toStringLong());
    if (secret === undefined || secret.scheme !== ACE.network.GROUP_SCHEME_NONE || secret.expectedUsage !== ACE.network.USAGE_PILVI_DPRF_13824_Q318) {
        throw new Error(`expected a PQ PRF secret (scheme 254, usage 16), got ${JSON.stringify(secret, (_, v) => typeof v === 'bigint' ? v.toString() : v)}`);
    }
    const epochChanges = await pqEpochChanges(opts.adminAccountAddress);
    if (epochChanges.current === undefined) throw new Error('PQ DKG done but network::pq_epoch_changes().current is none');
    return keypairId;
}

export type WorkerFault = 'wrong-partial' | 'unreachable';

/**
 * One PQ PRF derive through `ACE.PQPRF_Aptos.DerivationSession`, signed by `owner` like a wallet
 * would (origin `https://shelby.example`, which the demo hook accepts).
 *
 * `faults` maps a worker's committee slot to a misbehaviour simulated in the client's fetch:
 * - `wrong-partial`: the worker's real response is replaced by a well-formed, correctly
 *   encrypted response carrying a corrupted partial (a malicious worker);
 * - `unreachable`: the request fails as if the worker were down.
 */
export async function pqDerive(opts: {
    aceDeployment: ACE.AceDeployment;
    keypairId: AccountAddress;
    contractId: ACE.ContractID;
    label: Uint8Array;
    owner: Account;
    nonce: string;
    faults?: Map<number, WorkerFault>;
}): Promise<Uint8Array> {
    const faults = opts.faults ?? new Map<number, WorkerFault>();
    let session: ACE.PQPRF_Aptos.DerivationSession | undefined;
    const slotOf = new Map<string, number>();
    const faultyFetch: typeof globalThis.fetch = async (input, init) => {
        const slot = slotOf.get(String(input));
        const fault = slot === undefined ? undefined : faults.get(slot);
        if (fault === 'unreachable') throw new TypeError(`fetch failed (worker ${slot} made unreachable by the scenario)`);
        const resp = await fetch(input, init);
        if (fault !== 'wrong-partial' || !resp.ok) return resp;
        const s = session!;
        const ad = s.payload!.responseAd();
        const ct = ACE.pke.Ciphertext.fromHex((await resp.text()).trim()).unwrapOrThrow('response ct');
        const partial = (await ACE.pke.decrypt({ decryptionKey: s.responseDecryptionKey, ciphertext: ct, aad: ad }))
            .unwrapOrThrow('decrypt real partial');
        const bad = partial.slice();
        for (let k = ACE.pilvi.HEADER_LEN; k < bad.length; k += 11) bad[k] ^= 0xa5;
        const forged = await ACE.pke.encrypt({ encryptionKey: s.responseEncryptionKey, plaintext: bad, aad: ad });
        return new Response(forged.toHex(), { status: 200 });
    };

    session = await ACE.PQPRF_Aptos.DerivationSession.create({
        aceDeployment: opts.aceDeployment,
        keypairId: opts.keypairId,
        contractId: opts.contractId,
        label: opts.label,
        accountAddress: opts.owner.accountAddress,
        fetch: faultyFetch,
    });
    const msg = await session.getRequestToSign();
    if (faults.size > 0) {
        // Map endpoints to committee slots so the fetch wrapper knows whom it is talking to.
        const state = session.networkState!;
        for (const [slot, node] of state.curNodes.entries()) {
            const [endpoint] = await view(opts.aceDeployment.contractAddr, 'worker_config::get_endpoint', [node.toStringLong()]);
            slotOf.set(String(endpoint), slot);
        }
    }
    const fullMessage = buildAptosWalletFullMessage({
        accountAddress: opts.owner.accountAddress.toStringLong(),
        chainId: CHAIN_ID,
        message: msg,
        nonce: opts.nonce,
    });
    return session.deriveWithSignature({
        pubKey: opts.owner.publicKey,
        signature: opts.owner.sign(fullMessage),
        fullMessage,
    });
}

/** `pqDerive` must fail (and never return a value). Returns the error message. */
export async function expectPqDeriveFails(opts: Parameters<typeof pqDerive>[0]): Promise<string> {
    try {
        const v = await pqDerive(opts);
        throw new Error(`expected the PQ derive to fail, but it returned 0x${Buffer.from(v).toString('hex')}`);
    } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        if (msg.startsWith('expected the PQ derive to fail')) throw e;
        if (!/refusing to output a value/.test(msg)) throw new Error(`PQ derive failed for an unexpected reason: ${msg}`);
        return msg;
    }
}

export const hex = (b: Uint8Array) => `0x${Buffer.from(b).toString('hex')}`;
