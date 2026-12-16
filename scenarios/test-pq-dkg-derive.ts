// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Post-quantum threshold PRF: DKG + derive (protocols §6.3 and §7, wire-formats §3).
 *
 * 1. Localnet, core + one version, genesis committee of 4 nodes (state stores, PQ node agents).
 *    The example app (`prf-label-keys`) is published; it registers a key for "label-1" and
 *    "label-2".
 * 2. A node proposes one PQ PRF secret (usage 16), the others approve; the epoch change runs
 *    `pq_dkg` among the 4 nodes.
 * 3. Derive for (contract, "label-1") through `ACE.PQPRF_Aptos`, with the label key's proof
 *    over the session's response key: 32 bytes.
 * 4. Derive "label-1" again with a fresh session (new response key): identical output.
 * 5. Derive "label-2": a different output.
 * 6. A wrong proof (another key's signature): every node refuses (the app's hook says no).
 * 7. A valid proof (served with its own response key) replayed with a different response key,
 *    as a node that saw the request could try: every node refuses.
 * 8. A label the app does not allow ("label-3", no key registered): every node refuses.
 */

import { Ed25519PrivateKey } from '@aptos-labs/ts-sdk';
import * as ACE from '@aptos-labs/ace-sdk';

import { setupPqNetwork, type PqNetwork } from './common/ace-network';
import { assert, cleanupScenario, hex, log, runScenario, sameBytes, step } from './common/helpers';
import { runPqDkg } from './common/pq';
import { expectHookRefuses, pqDerive, pqDeriveEventually, type DeriveArgs } from './common/pq-derive';
import { labelProof, setupPrfApp } from './common/prf-app';

const COMMITTEE = [0, 1, 2, 3]; // the PQ secret derives t = 2 from n = 4
const encode = (s: string) => new TextEncoder().encode(s);

let net: PqNetwork | undefined;

function newSession(args: DeriveArgs, label: Uint8Array): Promise<ACE.PQPRF_Aptos.DerivationSession> {
    const { aceDeployment, keypairId, contractId } = args;
    return ACE.PQPRF_Aptos.DerivationSession.create({ aceDeployment, keypairId, contractId, label });
}

/** Steps 6–8: requests the app's hook must refuse on every node. `out1` is the output for
 *  `args.label`. */
async function refusedRequests(args: DeriveArgs, out1: Uint8Array): Promise<void> {
    const n = COMMITTEE.length;
    const x1 = args.label;

    step(6, 'A wrong proof (another key\'s signature) is refused');
    const wrong = await newSession(args, x1);
    await expectHookRefuses(wrong, labelProof(Ed25519PrivateKey.generate(), x1, wrong.getResponseEncKey()), n);

    step(7, 'A valid proof replayed with a different response key is refused');
    const seen = await newSession(args, x1);
    const seenProof = labelProof(args.labelKey, x1, seen.getResponseEncKey());
    assert(sameBytes(await seen.derive(seenProof), out1), 'the proof is valid with its own response key');
    const replay = await newSession(args, x1);
    assert(!sameBytes(seen.getResponseEncKey(), replay.getResponseEncKey()), 'sessions must have distinct response keys');
    await expectHookRefuses(replay, seenProof, n);

    step(8, 'A label the app does not allow is refused');
    const x3 = encode('label-3');
    const unknown = await newSession(args, x3);
    await expectHookRefuses(unknown, labelProof(args.labelKey, x3, unknown.getResponseEncKey()), n);
}

async function main(): Promise<void> {
    step(1, 'Localnet, core + version, genesis committee of 4 PQ nodes; the example app');
    net = await setupPqNetwork({ totalWorkers: COMMITTEE.length, genesisCommittee: COMMITTEE });
    const [x1, x2] = [encode('label-1'), encode('label-2')];
    const { contractId, labelKey } = await setupPrfApp(net.actors.appAdmin, [x1, x2]);

    step(2, 'PQ DKG: one Pilvi dPRF secret');
    const keypairId = await runPqDkg(net);
    const base: DeriveArgs = { aceDeployment: net.aceDeployment, keypairId, contractId, label: x1, labelKey };

    step(3, 'Derive "label-1"');
    const out1 = await pqDeriveEventually(base);
    assert(out1.length === 32, `PQ PRF output must be 32 bytes, got ${out1.length}`);
    console.log(`  out(label-1) = ${hex(out1)}`);

    step(4, 'Derive "label-1" again (fresh session and response key): same output');
    const out1b = await pqDerive(base);
    assert(sameBytes(out1b, out1), `repeat derive differs: ${hex(out1b)} vs ${hex(out1)}`);

    step(5, 'Derive "label-2": different output');
    const out2 = await pqDerive({ ...base, label: x2 });
    console.log(`  out(label-2) = ${hex(out2)}`);
    assert(!sameBytes(out2, out1), 'different labels must give different outputs');

    await refusedRequests(base, out1);

    log('PQ DKG + derive: outputs are 32 bytes, deterministic per label, distinct across labels, and gated by the app\'s proof.');
}

runScenario(main, () => {
    if (net) cleanupScenario(net.processes, net.localnetProc);
});
