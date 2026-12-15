// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Post-quantum threshold PRF under faulty workers (robust decoding, pilvi SPEC.md §5).
 *
 * Committee n = 7, so f = 2 and t = 3; robust decoding needs t + f = 5 consistent responders.
 *
 * 1. PQ DKG among 7 workers; honest derive x → V.
 * 2. f = 2 workers return wrong (well-formed, correctly encrypted) partials → still V.
 * 3. f + 1 = 3 wrong partials → error, never a value.
 * 4. f = 2 workers really offline (processes killed) → still V.
 * 5. Those 2 offline plus 1 wrong partial (3 faulty) → error, never a value.
 */

import { assert, cleanupScenario, fundAccount, log, sleep } from './common/helpers';
import { setupAceOnLocalnet, SetupAceOnLocalnetResult } from './common/ace-network';
import {
    deployOriginContract,
    expectPqDeriveFails,
    hex,
    makeStateStoreDir,
    pqDerive,
    runPqDkg,
    waitForPqKeys,
    WorkerFault,
} from './common/pq';

const COMMITTEE = [0, 1, 2, 3, 4, 5, 6];
const BLS_THRESHOLD = 4; // 2t > 7

function step(n: string | number, msg: string): void {
    console.log(`\n── Step ${n}: ${msg} ──`);
}

async function main() {
    let scenario: SetupAceOnLocalnetResult | undefined;
    let exitCode = 0;
    try {
        step(0, 'Bring up localnet + 7 workers with state stores; PQ DKG');
        scenario = await setupAceOnLocalnet({
            totalWorkers: COMMITTEE.length,
            epoch0WorkerIndices: COMMITTEE,
            epoch0Threshold: BLS_THRESHOLD,
            fundAccount,
            numKeypairs: 0,
            postDkgSettleMs: 0,
            stateStoreDir: makeStateStoreDir(),
        });
        const { actors, ace } = scenario;
        const owner = actors.alice;
        const contractId = await deployOriginContract(actors.admin);
        await waitForPqKeys(ace.adminAccountAddress, ace.workerAccounts);
        const keypairId = await runPqDkg({
            approvers: ace.epoch0WorkerAccounts.slice(0, BLS_THRESHOLD),
            adminAddr: actors.adminAddr,
            adminAccountAddress: ace.adminAccountAddress,
            expectedSecretsCountAfter: 1,
            timeoutMs: 360_000,
        });
        await sleep(10_000);
        const x = new TextEncoder().encode('fault-tolerance');
        const derive = (nonce: string, faults?: Map<number, WorkerFault>) =>
            pqDerive({ aceDeployment: ace.aceDeployment, keypairId, contractId, label: x, owner, nonce, faults });
        const failing = (nonce: string, faults?: Map<number, WorkerFault>) =>
            expectPqDeriveFails({ aceDeployment: ace.aceDeployment, keypairId, contractId, label: x, owner, nonce, faults });

        step(1, 'All honest');
        const v = await derive('ft-0');
        console.log(`  out = ${hex(v)}`);

        step(2, 'f = 2 wrong partials (slots 1 and 5) → same output');
        const v2 = await derive('ft-1', new Map([[1, 'wrong-partial'], [5, 'wrong-partial']]));
        assert(Buffer.from(v2).equals(Buffer.from(v)), `output changed with f wrong partials: ${hex(v2)}`);

        step(3, 'f + 1 = 3 wrong partials (slots 0, 3, 6) → error, no value');
        const e3 = await failing('ft-2', new Map([[0, 'wrong-partial'], [3, 'wrong-partial'], [6, 'wrong-partial']]));
        console.log(`  refused: ${e3.slice(0, 160)}…`);

        step(4, 'f = 2 workers offline (kill workers 2 and 4) → same output');
        for (const i of [2, 4]) for (const p of ace.workersByIndex[i]!) p.kill('SIGKILL');
        await sleep(2_000);
        const v4 = await derive('ft-3');
        assert(Buffer.from(v4).equals(Buffer.from(v)), `output changed with f workers offline: ${hex(v4)}`);

        step(5, '2 offline + 1 wrong partial (slot 0) → error, no value');
        const e5 = await failing('ft-4', new Map([[0, 'wrong-partial']]));
        console.log(`  refused: ${e5.slice(0, 160)}…`);

        log('PQ fault tolerance: up to f faulty workers never change the output; more than f gives an error, never a value.');
    } catch (err) {
        console.error('\nTest failed:', err);
        exitCode = 1;
    } finally {
        if (scenario) cleanupScenario(scenario.ace.workers, scenario.localnetProc);
        process.exit(exitCode);
    }
}

main();
