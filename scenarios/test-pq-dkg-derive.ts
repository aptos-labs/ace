// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Post-quantum threshold PRF: DKG + derive (protocols §9.3, wire-formats §2.9).
 *
 * 1. Localnet, ACE contracts, 4 workers running the PQ node agent (`--state-store`).
 * 2. Wait for every worker's bootstrap `pq_share_key`, then propose + approve one PQ PRF secret
 *    (primitive 4, usage 16). The epoch change runs `pq_dkg` among the 4 workers.
 * 3. Derive for (contract, owner, x = "label-1") through `ACE.PQPRF_Aptos`: 32 bytes.
 * 4. Derive the same x again with a fresh session (new response key): identical output.
 * 5. Derive x' = "label-2": a different output.
 * 6. A wallet signature for another origin is refused by the app's hook: no output.
 */

import * as ACE from '@aptos-labs/ace-sdk';

import { assert, cleanupScenario, fundAccount, log, sleep } from './common/helpers';
import { setupAceOnLocalnet, SetupAceOnLocalnetResult } from './common/ace-network';
import { CHAIN_ID } from './common/config';
import { buildAptosWalletFullMessage } from './common/aptos-wallet-message';
import { deployOriginContract, hex, makeStateStoreDir, pqDerive, runPqDkg, waitForPqKeys } from './common/pq';

const COMMITTEE = [0, 1, 2, 3];
const BLS_THRESHOLD = 3; // network threshold (BLS rule 2t > n); the PQ secret derives t = 2 from n = 4

function step(n: string | number, msg: string): void {
    console.log(`\n── Step ${n}: ${msg} ──`);
}

async function main() {
    let scenario: SetupAceOnLocalnetResult | undefined;
    let exitCode = 0;
    try {
        step(1, 'Bring up localnet + 4 workers with state stores (PQ node agents)');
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

        step(2, 'PQ DKG: one Pilvi dPRF secret');
        await waitForPqKeys(ace.adminAccountAddress, ace.workerAccounts);
        const keypairId = await runPqDkg({
            approvers: ace.epoch0WorkerAccounts.slice(0, BLS_THRESHOLD),
            adminAddr: actors.adminAddr,
            adminAccountAddress: ace.adminAccountAddress,
            expectedSecretsCountAfter: 1,
        });
        log(`PQ secret ${keypairId.toStringLong()} is live`);
        await sleep(10_000); // maintainers publish the new shares; handlers pick them up

        step(3, 'Derive x = "label-1"');
        const x1 = new TextEncoder().encode('label-1');
        const out1 = await pqDerive({ aceDeployment: ace.aceDeployment, keypairId, contractId, label: x1, owner, nonce: 'pq-1' });
        assert(out1.length === 32, `PQ PRF output must be 32 bytes, got ${out1.length}`);
        console.log(`  out(label-1) = ${hex(out1)}`);

        step(4, 'Derive x again (fresh session and response key): same output');
        const out1b = await pqDerive({ aceDeployment: ace.aceDeployment, keypairId, contractId, label: x1, owner, nonce: 'pq-1b' });
        assert(Buffer.from(out1b).equals(Buffer.from(out1)), `repeat derive differs: ${hex(out1b)} vs ${hex(out1)}`);

        step(5, 'Derive x\' = "label-2": different output');
        const out2 = await pqDerive({
            aceDeployment: ace.aceDeployment, keypairId, contractId,
            label: new TextEncoder().encode('label-2'), owner, nonce: 'pq-2',
        });
        console.log(`  out(label-2) = ${hex(out2)}`);
        assert(!Buffer.from(out2).equals(Buffer.from(out1)), 'different inputs must give different outputs');

        step(6, 'A signature for another origin is refused by the app hook');
        const session = await ACE.PQPRF_Aptos.DerivationSession.create({
            aceDeployment: ace.aceDeployment, keypairId, contractId, label: x1, accountAddress: owner.accountAddress,
        });
        const msg = await session.getRequestToSign();
        const fullMessage = buildAptosWalletFullMessage({
            accountAddress: owner.accountAddress, chainId: CHAIN_ID, message: msg, nonce: 'pq-bad-origin',
            application: 'https://evil.example',
        });
        let refused = false;
        try {
            await session.deriveWithSignature({ pubKey: owner.publicKey, signature: owner.sign(fullMessage), fullMessage });
        } catch (e) {
            refused = /refusing to output a value/.test((e as Error).message) && /HTTP 403/.test((e as Error).message);
            console.log(`  refused as expected: ${(e as Error).message.slice(0, 160)}…`);
        }
        assert(refused, 'a request for a different origin must be refused (403 from every worker)');

        log('PQ DKG + derive: outputs are 32 bytes, deterministic per input, distinct across inputs, and policy-gated.');
    } catch (err) {
        console.error('\nTest failed:', err);
        exitCode = 1;
    } finally {
        if (scenario) cleanupScenario(scenario.ace.workers, scenario.localnetProc);
        process.exit(exitCode);
    }
}

main();
