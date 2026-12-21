// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Post-quantum threshold PRF under faulty workers (robust decoding, pilvi SPEC.md §5).
 *
 * Genesis committee n = 7, so f = 2 and t = 3; robust decoding needs t + f = 5 consistent
 * responders. Committee slot i is worker i.
 *
 * 1. PQ DKG among the 7 nodes; honest derive x → V.
 * 2. f = 2 workers return wrong (well-formed, correctly encrypted) partials → still V.
 * 3. f + 1 = 3 wrong partials → error, never a value.
 * 4. f = 2 workers really offline (processes killed) → still V.
 * 5. Those 2 offline plus 1 wrong partial (3 faulty) → error, never a value.
 */

import { setupPqNetwork, type PqNetwork } from './common/ace-network';
import { assert, cleanupScenario, hex, log, runScenario, sameBytes, sleep, step } from './common/helpers';
import { runPqDkg } from './common/pq';
import {
    expectPqDeriveFails,
    pqDerive,
    pqDeriveEventually,
    waitForAllSharesReady,
    type DeriveArgs,
    type WorkerFault,
} from './common/pq-derive';
import { setupPrfApp } from './common/prf-app';

const COMMITTEE = [0, 1, 2, 3, 4, 5, 6];

let net: PqNetwork | undefined;

async function main(): Promise<void> {
    step(0, 'Localnet, core + version, genesis committee of 7 PQ nodes; PQ DKG');
    net = await setupPqNetwork({ totalWorkers: COMMITTEE.length, genesisCommittee: COMMITTEE });
    const label = new TextEncoder().encode('fault-tolerance');
    const { contractId, labelKey } = await setupPrfApp(net.actors.appAdmin, [label]);
    const keypairId = await runPqDkg(net, 360_000);
    const args: DeriveArgs = { aceDeployment: net.aceDeployment, keypairId, contractId, label, labelKey };
    const faulty = (entries: [number, WorkerFault][]) => new Map<number, WorkerFault>(entries);

    step(1, 'All honest');
    const v = await pqDeriveEventually(args);
    console.log(`  out = ${hex(v)}`);

    step('1b', 'wait until every committee node has pulled and stored its share');
    await waitForAllSharesReady(args, COMMITTEE.length);

    step(2, 'f = 2 wrong partials (slots 1 and 5) -> same output');
    const v2 = await pqDerive({ ...args, faults: faulty([[1, 'wrong-partial'], [5, 'wrong-partial']]) });
    assert(sameBytes(v2, v), `output changed with f wrong partials: ${hex(v2)}`);

    step(3, 'f + 1 = 3 wrong partials (slots 0, 3, 6) -> error, no value');
    const threeWrong = faulty([[0, 'wrong-partial'], [3, 'wrong-partial'], [6, 'wrong-partial']]);
    const e3 = await expectPqDeriveFails({ ...args, faults: threeWrong });
    console.log(`  refused: ${e3.slice(0, 160)}...`);

    step(4, 'f = 2 workers offline (kill workers 2 and 4) -> same output');
    for (const i of [2, 4]) for (const p of net.processesByIndex[i]!) p.kill('SIGKILL');
    await sleep(2_000);
    const v4 = await pqDerive(args);
    assert(sameBytes(v4, v), `output changed with f workers offline: ${hex(v4)}`);

    step(5, '2 offline + 1 wrong partial (slot 0) -> error, no value');
    const e5 = await expectPqDeriveFails({ ...args, faults: faulty([[0, 'wrong-partial']]) });
    console.log(`  refused: ${e5.slice(0, 160)}...`);

    log('PQ fault tolerance: up to f faulty workers never change the output; more than f gives an error, never a value.');
}

runScenario(main, () => {
    if (net) cleanupScenario(net.processes, net.localnetProc);
});
