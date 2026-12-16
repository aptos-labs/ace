// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Post-quantum threshold PRF: DKG + derive (protocols §6.3 and §7, wire-formats §3).
 *
 * 1. Localnet, core + one version, genesis committee of 4 nodes (state stores, PQ node agents).
 * 2. A node proposes one PQ PRF secret (usage 16), the others approve; the epoch change runs
 *    `pq_dkg` among the 4 nodes.
 * 3. Derive for (contract, owner, x = "label-1") through `ACE.PQPRF_Aptos`: 32 bytes.
 * 4. Derive the same x again with a fresh session (new response key): identical output.
 * 5. Derive x' = "label-2": a different output.
 * 6. A wallet signature for another origin is refused by the app's hook: no output.
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';
import * as ACE from '@aptos-labs/ace-sdk';

import { setupPqNetwork, type PqNetwork } from './common/ace-network';
import { buildAptosWalletFullMessage } from './common/aptos-wallet-message';
import { CHAIN_ID } from './common/config';
import { assert, cleanupScenario, hex, log, runScenario, sameBytes, step } from './common/helpers';
import { deployOriginContract, runPqDkg } from './common/pq';
import { pqDerive, pqDeriveEventually } from './common/pq-derive';

const COMMITTEE = [0, 1, 2, 3]; // the PQ secret derives t = 2 from n = 4

let net: PqNetwork | undefined;

/** A request signed for another origin must be refused by every worker (HTTP 403). */
async function expectOriginRefused(
    network: PqNetwork, args: { keypairId: AccountAddress; contractId: ACE.ContractID; label: Uint8Array },
): Promise<void> {
    const owner = network.actors.alice;
    const session = await ACE.PQPRF_Aptos.DerivationSession.create({
        aceDeployment: network.aceDeployment, ...args, accountAddress: owner.accountAddress,
    });
    const fullMessage = buildAptosWalletFullMessage({
        accountAddress: owner.accountAddress, chainId: CHAIN_ID, message: await session.getRequestToSign(),
        nonce: 'pq-bad-origin', application: 'https://evil.example',
    });
    try {
        await session.deriveWithSignature({ pubKey: owner.publicKey, signature: owner.sign(fullMessage), fullMessage });
    } catch (e) {
        const msg = (e as Error).message;
        console.log(`  refused as expected: ${msg.slice(0, 160)}...`);
        assert(/refusing to output a value/.test(msg) && /HTTP 403/.test(msg), `unexpected refusal: ${msg}`);
        return;
    }
    throw new Error('a request for a different origin must be refused (403 from every worker)');
}

async function main(): Promise<void> {
    step(1, 'Localnet, core + version, genesis committee of 4 PQ nodes');
    net = await setupPqNetwork({ totalWorkers: COMMITTEE.length, genesisCommittee: COMMITTEE });
    const owner = net.actors.alice;
    const contractId = await deployOriginContract(net.actors.appAdmin);

    step(2, 'PQ DKG: one Pilvi dPRF secret');
    const keypairId = await runPqDkg(net);
    const base = { aceDeployment: net.aceDeployment, keypairId, contractId, owner };

    step(3, 'Derive x = "label-1"');
    const x1 = new TextEncoder().encode('label-1');
    const out1 = await pqDeriveEventually({ ...base, label: x1, nonce: 'pq-1' });
    assert(out1.length === 32, `PQ PRF output must be 32 bytes, got ${out1.length}`);
    console.log(`  out(label-1) = ${hex(out1)}`);

    step(4, 'Derive x again (fresh session and response key): same output');
    const out1b = await pqDerive({ ...base, label: x1, nonce: 'pq-1b' });
    assert(sameBytes(out1b, out1), `repeat derive differs: ${hex(out1b)} vs ${hex(out1)}`);

    step(5, 'Derive x\' = "label-2": different output');
    const out2 = await pqDerive({ ...base, label: new TextEncoder().encode('label-2'), nonce: 'pq-2' });
    console.log(`  out(label-2) = ${hex(out2)}`);
    assert(!sameBytes(out2, out1), 'different inputs must give different outputs');

    step(6, 'A signature for another origin is refused by the app hook');
    await expectOriginRefused(net, { keypairId, contractId, label: x1 });

    log('PQ DKG + derive: outputs are 32 bytes, deterministic per input, distinct across inputs, and policy-gated.');
}

runScenario(main, () => {
    if (net) cleanupScenario(net.processes, net.localnetProc);
});
