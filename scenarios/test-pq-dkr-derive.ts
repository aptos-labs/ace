// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Post-quantum threshold PRF across resharing (protocols §9.3–§9.4, wire-formats §2.9).
 *
 * 1. 5 workers with PQ node agents; epoch-0 committee = workers 0..3 (n = 4).
 * 2. PQ DKG of one Pilvi dPRF secret; derive x → V.
 * 3. Epoch change 4 → 5 (workers 0..4) retaining the PQ secret: `pq_dkr` reshares it. The
 *    current PQ epoch change is the new attempt; derive x again → V (now with t = 2, f = 1 over
 *    5 holders).
 * 4. Epoch change with a member swap: drop worker 0 (committee 1..4, n = 4). Derive x → V.
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';

import {
    assert,
    cleanupScenario,
    fundAccount,
    getNetworkState,
    log,
    proposeAndApprove,
    serializeCommitteeChangeProposal,
    sleep,
    waitFor,
} from './common/helpers';
import { setupAceOnLocalnet, SetupAceOnLocalnetResult } from './common/ace-network';
import { deployOriginContract, hex, makeStateStoreDir, pqDerive, pqEpochChanges, runPqDkg, waitForPqKeys } from './common/pq';

const TOTAL_WORKERS = 5;
const EPOCH0 = [0, 1, 2, 3];
const BLS_THRESHOLD = 3; // 2t > n holds for n = 4 and n = 5

function step(n: string | number, msg: string): void {
    console.log(`\n── Step ${n}: ${msg} ──`);
}

async function main() {
    let scenario: SetupAceOnLocalnetResult | undefined;
    let exitCode = 0;
    try {
        step(1, 'Bring up localnet + 5 workers with state stores; committee = workers 0..3');
        scenario = await setupAceOnLocalnet({
            totalWorkers: TOTAL_WORKERS,
            epoch0WorkerIndices: EPOCH0,
            epoch0Threshold: BLS_THRESHOLD,
            fundAccount,
            numKeypairs: 0,
            postDkgSettleMs: 0,
            stateStoreDir: makeStateStoreDir(),
        });
        const { actors, ace } = scenario;
        const owner = actors.alice;
        const contractId = await deployOriginContract(actors.admin);
        const x = new TextEncoder().encode('reshare-me');

        step(2, 'PQ DKG (n = 4) and derive x');
        await waitForPqKeys(ace.adminAccountAddress, ace.workerAccounts);
        const keypairId = await runPqDkg({
            approvers: ace.epoch0WorkerAccounts.slice(0, BLS_THRESHOLD),
            adminAddr: actors.adminAddr,
            adminAccountAddress: ace.adminAccountAddress,
            expectedSecretsCountAfter: 1,
        });
        await sleep(10_000);
        const v0 = await pqDerive({ aceDeployment: ace.aceDeployment, keypairId, contractId, label: x, owner, nonce: 'dkr-0' });
        const ec0 = (await pqEpochChanges(ace.adminAccountAddress)).current;
        console.log(`  epoch change ${ec0}: out = ${hex(v0)}`);

        const reshare = async (nodes: number[], approverIdx: number[], nonce: string): Promise<Uint8Array> => {
            const before = (await getNetworkState(ace.adminAccountAddress)).unwrapOrThrow('state before epoch change');
            const target = before.epoch + 1;
            const approvers = approverIdx.map((i) => ace.workerAccounts[i]!);
            await proposeAndApprove(
                approvers[0]!,
                approvers,
                actors.adminAddr,
                serializeCommitteeChangeProposal(nodes.map((i) => ace.workerAccounts[i]!.accountAddress), BLS_THRESHOLD),
            );
            await waitFor(`epoch ${target}`, async () => {
                const s = await getNetworkState(ace.adminAccountAddress);
                return s.isOk && s.okValue!.epoch === target;
            }, 300_000, 2_000);
            const after = (await getNetworkState(ace.adminAccountAddress)).unwrapOrThrow('state after epoch change');
            const nodesAfter = after.curNodes.map((a: AccountAddress) => a.toStringLong());
            assert(
                JSON.stringify(nodesAfter) === JSON.stringify(nodes.map((i) => ace.workerAccounts[i]!.accountAddress.toStringLong())),
                `committee after epoch change: ${nodesAfter}`,
            );
            const secret = after.secrets.find((s) => s.keypairId.toStringLong() === keypairId.toStringLong());
            assert(secret !== undefined, 'the PQ secret is retained');
            const ec = (await pqEpochChanges(ace.adminAccountAddress)).current;
            console.log(`  epoch ${target}: committee ${nodes}, epoch change ${ec}, current session ${secret!.currentSession.toStringLong()}`);
            await sleep(10_000);
            return pqDerive({ aceDeployment: ace.aceDeployment, keypairId, contractId, label: x, owner, nonce });
        };

        step(3, 'Epoch change 4 → 5 (pq_dkr), derive x again');
        const v1 = await reshare([0, 1, 2, 3, 4], [0, 1, 2], 'dkr-1');
        assert(Buffer.from(v1).equals(Buffer.from(v0)), `output changed across 4 → 5: ${hex(v1)} vs ${hex(v0)}`);
        const ec1 = (await pqEpochChanges(ace.adminAccountAddress)).current;
        assert(ec1 !== undefined && ec1 !== ec0, `the current epoch change must change (${ec0} → ${ec1})`);

        step(4, 'Epoch change with a member swap (drop worker 0), derive x again');
        const v2 = await reshare([1, 2, 3, 4], [0, 1, 2], 'dkr-2');
        assert(Buffer.from(v2).equals(Buffer.from(v0)), `output changed across the swap: ${hex(v2)} vs ${hex(v0)}`);

        log('PQ DKR: the derived output is identical before and after resharing (4 → 5, then a member swap).');
    } catch (err) {
        console.error('\nTest failed:', err);
        exitCode = 1;
    } finally {
        if (scenario) cleanupScenario(scenario.ace.workers, scenario.localnetProc);
        process.exit(exitCode);
    }
}

main();
