// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * PQ DKR protocol on its own (protocols §6.4; SPEC §10): mask-and-open resharing of a DKG secret
 * to a different committee. Each old holder runs `network-node pq-dkr-src` and each new holder
 * `network-node pq-dkr-dst`; the old holders run the reconstruction of the masked secret
 * (`pq_recon`) inside `pq-dkr-src`.
 *
 * 1. Localnet, the packages up to `pq-dkr` and the core, five nodes (0..4).
 * 2. A DKG among nodes 0..3 (`pq_dkg::new_session_entry`, `pq-dkg` on each) creates the secret.
 * 3. `pq_dkr::new_session_entry`: reshare it from nodes 0..3 to nodes 1..4. Node 0 is only an old
 *    holder, node 4 only a new one, nodes 1..3 are both.
 * 4. Nodes 0..3 run `pq-dkr-src` (with the DKG as `--prev-session`), nodes 1..4 `pq-dkr-dst` (nodes
 *    1..3 run both, as two processes over one state store): each
 *    old holder deals a dual VSS session toward both committees, the old holders reconstruct the
 *    secret plus the mask and vote for its hash, and each new holder fetches it, derives its new
 *    share and ACKs.
 * 5. The DKR is DONE, and the new holders (which held no share before) have stored a share.
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';
import { assert, cleanupScenario, log, runScenario, step } from './common/helpers';
import { submitOk } from './common/chain';
import {
    addrsOf, createdSession, holderInfos, randomAddress, setupProtocolTest, spawnProtocol, stopAll, waitForView,
    waitUntil, type ProtocolTest,
} from './common/pq-protocols';
import { hasSecretShare } from './common/pq-store';
import { USAGE_PQ_PRF } from './common/ace/epoch-spec';

let test: ProtocolTest | undefined;

const NOTE = 'PQ PRF secret';

async function runDkg(t: ProtocolTest, ace: string, ec: AccountAddress): Promise<AccountAddress> {
    const old = t.nodes.slice(0, 4);
    const created = await submitOk(t.admin, `${ace}::pq_dkg::new_session_entry`, [
        addrsOf(old), USAGE_PQ_PRF, NOTE, ec, holderInfos(old),
    ]);
    const dkg = createdSession(created, 'pq_dkg');
    const procs = old.map((n) => spawnProtocol(t, 'pq-dkg', n, dkg));
    await waitForView(`${ace}::pq_dkg::completed`, dkg, 'the DKG to complete', 600_000);
    // DONE needs only n - f nodes to have finished; stop the others only after they hold a share.
    for (const [i, n] of old.entries()) {
        await waitUntil(`node ${i} to persist its DKG share`, () => hasSecretShare(n.stateDir), 120_000);
    }
    await stopAll(procs);
    return dkg;
}

async function main(): Promise<void> {
    step(1, 'Localnet, the DKR packages, five nodes');
    test = await setupProtocolTest(['pke', 'secret-usage', 'pq-vss', 'pq-recon', 'pq-dkg', 'pq-dkr'], 5);
    const { admin, nodes } = test;
    const ace = admin.accountAddress.toStringLong();
    const [oldNodes, newNodes] = [nodes.slice(0, 4), nodes.slice(1, 5)];

    step(2, 'A DKG among nodes 0..3 creates the secret');
    const ec1 = randomAddress();
    const dkg = await runDkg(test, ace, ec1);
    log(`secret ${dkg.toStringLong()}`);
    assert(!hasSecretShare(nodes[4]!.stateDir), 'node 4 holds no share before the DKR');

    step(3, 'Create the DKR session: reshare from nodes 0..3 to nodes 1..4');
    const ec2 = randomAddress();
    const created = await submitOk(admin, `${ace}::pq_dkr::new_session_entry`, [
        dkg, dkg, USAGE_PQ_PRF, NOTE, ec1, addrsOf(oldNodes), addrsOf(newNodes), ec2,
        holderInfos(oldNodes), holderInfos(newNodes),
    ]);
    const dkr = createdSession(created, 'pq_dkr');
    log(`DKR session ${dkr.toStringLong()}`);

    step(4, 'Old holders run pq-dkr-src, new holders pq-dkr-dst');
    oldNodes.forEach((n) => spawnProtocol(test!, 'pq-dkr-src', n, dkr, ['--prev-session', dkg.toStringLong()]));
    newNodes.forEach((n) => spawnProtocol(test!, 'pq-dkr-dst', n, dkr));
    await waitForView(`${ace}::pq_dkr::completed`, dkr, 'the DKR to complete', 900_000);

    step(5, 'Every new holder has stored a share, node 4 for the first time');
    // The DKR is DONE once all new holders ACKed (or n' - f' did by the deadline), and a new holder
    // persists its share before it ACKs, so each of them holds one.
    for (const [i, n] of newNodes.entries()) {
        await waitUntil(`new holder node ${i + 1} to persist its share`, () => hasSecretShare(n.stateDir), 300_000);
    }
    log('PQ DKR: the secret was reshared from nodes 0..3 to nodes 1..4.');
}

runScenario(main, () => {
    if (test) cleanupScenario(test.processes, test.localnet);
});
