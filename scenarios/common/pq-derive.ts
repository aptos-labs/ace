// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * The `ACE.PQPRF_Aptos` derive flow against the example app (`prf-app.ts`), optionally with a
 * fetch wrapper that makes chosen committee slots misbehave.
 */

import { AccountAddress, Ed25519PrivateKey } from '@aptos-labs/ts-sdk';
import * as ACE from '@aptos-labs/ace-sdk';

import { readNetwork } from './ace/read';
import { assert, log, sleep } from './helpers';
import { labelProof } from './prf-app';

/**
 * - `wrong-partial`: the worker's real response is replaced by a well-formed, correctly
 *   encrypted response carrying a corrupted partial (a malicious worker);
 * - `unreachable`: the request fails as if the worker were down.
 */
export type WorkerFault = 'wrong-partial' | 'unreachable';

export interface DeriveArgs {
    aceDeployment: ACE.AceDeployment;
    keypairId: AccountAddress;
    contractId: ACE.ContractID;
    label: Uint8Array;
    /** The key the app has registered for `label`; it signs the proof. */
    labelKey: Ed25519PrivateKey;
    /** Committee slot → misbehaviour. */
    faults?: Map<number, WorkerFault>;
}

/** Replace a response by the same partial with corrupted coefficients, re-encrypted. */
async function forgeResponse(session: ACE.PQPRF_Aptos.DerivationSession, resp: Response): Promise<Response> {
    const ad = session.payload!.responseAd();
    const ct = ACE.pke.Ciphertext.fromHex((await resp.text()).trim()).unwrapOrThrow('response ct');
    const partial = (await ACE.pke.decrypt({ decryptionKey: session.responseDecryptionKey, ciphertext: ct, aad: ad }))
        .unwrapOrThrow('decrypt real partial');
    const bad = partial.slice();
    for (let k = ACE.pilvi.HEADER_LEN; k < bad.length; k += 11) bad[k] ^= 0xa5;
    const forged = await ACE.pke.encrypt({ encryptionKey: session.responseEncryptionKey, plaintext: bad, aad: ad });
    return new Response(forged.toHex(), { status: 200 });
}

/** A fetch that applies `faults` to the endpoints of the slots in `slotOf`. */
function faultyFetch(
    faults: Map<number, WorkerFault>,
    slotOf: Map<string, number>,
    session: () => ACE.PQPRF_Aptos.DerivationSession,
): typeof globalThis.fetch {
    return async (input, init) => {
        const slot = slotOf.get(String(input));
        const fault = slot === undefined ? undefined : faults.get(slot);
        if (fault === 'unreachable') throw new TypeError(`fetch failed (slot ${slot} made unreachable by the scenario)`);
        const resp = await fetch(input, init);
        return fault === 'wrong-partial' && resp.ok ? forgeResponse(session(), resp) : resp;
    };
}

/** A session for `opts` whose worker requests go through `faultyFetch(opts.faults)`. */
async function faultySession(opts: DeriveArgs): Promise<ACE.PQPRF_Aptos.DerivationSession> {
    const faults = opts.faults ?? new Map<number, WorkerFault>();
    const slotOf = new Map<string, number>();
    if (faults.size > 0) {
        const state = await readNetwork(opts.aceDeployment.contractAddr);
        state.nodes.forEach((n, slot) => slotOf.set(n.endpoint, slot));
    }
    let session: ACE.PQPRF_Aptos.DerivationSession | undefined;
    session = await ACE.PQPRF_Aptos.DerivationSession.create({
        aceDeployment: opts.aceDeployment,
        keypairId: opts.keypairId,
        contractId: opts.contractId,
        label: opts.label,
        fetch: faultyFetch(faults, slotOf, () => session!),
    });
    return session;
}

/** One PQ PRF derive, with the label key's proof over the session's response key. */
export async function pqDerive(opts: DeriveArgs): Promise<Uint8Array> {
    const session = await faultySession(opts);
    return session.derive(labelProof(opts.labelKey, opts.label, session.getResponseEncKey()));
}

/** `pqDerive` must fail with "refusing to output a value" (never a value). Returns the error. */
export async function expectPqDeriveFails(opts: DeriveArgs): Promise<string> {
    return expectRefusal(pqDerive(opts));
}

/**
 * `session.derive(proof)` must be refused by the app's hook on every one of the `n` nodes: no
 * value, and HTTP 403 from each node.
 */
export async function expectHookRefuses(session: ACE.PQPRF_Aptos.DerivationSession, proof: Uint8Array, n: number): Promise<void> {
    const msg = await expectRefusal(session.derive(proof));
    const refusals = msg.match(/HTTP 403/g)?.length ?? 0;
    assert(refusals === n, `expected HTTP 403 from all ${n} nodes, got ${refusals}: ${msg}`);
    console.log(`  refused by all ${n} nodes (HTTP 403)`);
}

async function expectRefusal(derivation: Promise<Uint8Array>): Promise<string> {
    let value: Uint8Array;
    try {
        value = await derivation;
    } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        if (!/refusing to output a value/.test(msg)) throw new Error(`PQ derive failed for an unexpected reason: ${msg}`);
        return msg;
    }
    throw new Error(`expected the PQ derive to fail, but it returned 0x${Buffer.from(value).toString('hex')}`);
}

/**
 * `pqDerive`, retried every 5 s until it succeeds or `timeoutMs` passes (nodes pick up new shares
 * and keys shortly after an epoch change or a version switch). Throws the last error on timeout.
 */
export async function pqDeriveEventually(opts: DeriveArgs, timeoutMs = 90_000): Promise<Uint8Array> {
    const deadline = Date.now() + timeoutMs;
    for (let attempt = 1; ; attempt++) {
        try {
            return await pqDerive(opts);
        } catch (e) {
            const msg = e instanceof Error ? e.message : String(e);
            if (Date.now() + 5_000 > deadline) throw new Error(`PQ derive did not succeed within ${timeoutMs / 1000} s: ${msg}`);
            log(`derive attempt ${attempt} failed, retrying: ${msg.slice(0, 200)}`);
            await sleep(5_000);
        }
    }
}
