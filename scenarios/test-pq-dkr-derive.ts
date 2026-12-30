// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Post-quantum threshold PRF across resharing (protocols §6.3–§6.4 and §7, wire-formats §3).
 *
 * 1. 5 workers run nodes; the genesis committee is workers 0..3 (n = 4).
 * 2. PQ DKG of one Pilvi dPRF secret; derive x → V.
 * 3. Epoch change 4 → 5 (workers 0..4) retaining the secret: worker 4 registers its endpoint
 *    and key with the attempt (nothing on chain beforehand) and `pq_dkr` reshares it. The
 *    epoch's epoch change is the new attempt and the previous one is kept as the buffer; derive
 *    x again → V (now t = 2, f = 1 over 5 holders).
 * 4. Epoch change with a member swap: drop worker 0 (committee 1..4, n = 4). Derive x → V.
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';

import { longHex, readNetwork } from './common/ace/read';
import { setupPqNetwork, type PqNetwork } from './common/ace-network';
import { assert, cleanupScenario, hex, log, runScenario, sameBytes, step } from './common/helpers';
import { assertEpochKeys, assertOnlyCurrentMaterialKept, runEpochChange, runPqDkg } from './common/pq';
import { pqDeriveEventually, type DeriveArgs } from './common/pq-derive';
import { setupPrfApp } from './common/prf-app';

const TOTAL_WORKERS = 5;
const GENESIS = [0, 1, 2, 3];

let net: PqNetwork | undefined;

/** Epoch change to the committee `indices`, retaining every secret; checks the new epoch. */
async function reshareTo(network: PqNetwork, indices: number[], keypairId: AccountAddress): Promise<void> {
    const nodes = indices.map((i) => network.workers[i]!.accountAddress);
    const description = `reshare to ${indices}`;
    const { before, after } = await runEpochChange(network, { nodes }, { description, timeoutMs: 300_000 });
    const committee = longHex(after.nodes.map((n) => n.addr));
    assert(JSON.stringify(committee) === JSON.stringify(longHex(nodes)), `committee after epoch change: ${indices} expected`);
    const secret = after.secrets.find((s) => s.keypairId.equals(keypairId));
    assert(secret !== undefined, 'the PQ secret is retained');
    const old = before.secrets.find((s) => s.keypairId.equals(keypairId))!;
    assert(!secret.session.equals(old.session), 'the retained secret is now held from a new (DKR) session');
    assert(!after.epochChange.equals(before.epochChange), `the epoch change must change (still ${after.epochChange})`);
    assert(after.previousEpochChange.equals(before.epochChange), 'the previous epoch change is the last epoch\'s');
    assertEpochKeys(after);
}

async function main(): Promise<void> {
    step(1, 'Localnet, core + version, 5 nodes; genesis committee = workers 0..3');
    net = await setupPqNetwork({ totalWorkers: TOTAL_WORKERS, genesisCommittee: GENESIS });
    const x = new TextEncoder().encode('reshare-me');
    const { contractId, labelKey } = await setupPrfApp(net.actors.appAdmin, [x]);

    step(2, 'PQ DKG (n = 4) and derive x');
    const keypairId = await runPqDkg(net);
    const args: DeriveArgs = { aceDeployment: net.aceDeployment, keypairId, contractId, label: x, labelKey };
    const v0 = await pqDeriveEventually(args);
    console.log(`  out = ${hex(v0)}`);

    step(3, 'Epoch change 4 -> 5 (worker 4 registers with the attempt; pq_dkr), derive x again');
    await reshareTo(net, [0, 1, 2, 3, 4], keypairId);
    const v1 = await pqDeriveEventually(args);
    assert(sameBytes(v1, v0), `output changed across 4 -> 5: ${hex(v1)} vs ${hex(v0)}`);

    step(4, 'Epoch change with a member swap (drop worker 0), derive x again');
    await reshareTo(net, [1, 2, 3, 4], keypairId);
    const v2 = await pqDeriveEventually(args);
    assert(sameBytes(v2, v0), `output changed across the swap: ${hex(v2)} vs ${hex(v0)}`);

    step(5, 'Past the buffer window, only the current epoch\'s material is left in the state stores');
    await assertOnlyCurrentMaterialKept(net, (await readNetwork(net.core)).epochChange, 120_000);

    log('PQ DKR: the derived output is identical before and after resharing (4 -> 5, then a member swap).');
}

runScenario(main, () => {
    if (net) cleanupScenario(net.processes, net.localnetProc);
});
