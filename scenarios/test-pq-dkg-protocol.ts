// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * PQ DKG protocol on its own (protocols §6.3): four nodes generate a Pilvi dPRF secret, each
 * running `network-node pq-dkg`, which runs the dealer and the recipient of every VSS session
 * of the DKG.
 *
 * 1. Localnet, `pke`, `secret-usage`, `pq-vss` and `pq-dkg` published, four nodes.
 * 2. `pq_dkg::new_session_entry` with the four workers, their keys and endpoints.
 * 3. Every node runs `pq-dkg`: each deals one VSS session and receives from all four.
 * 4. The DKG is DONE with all four dealers qualified, each of the four VSS sessions SUCCEEDED,
 *    and every node has stored its share of the sum.
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';
import { assert, cleanupScenario, log, runScenario, step } from './common/helpers';
import { submitOk, view, type MoveFunction } from './common/chain';
import {
    addrsOf, createdSession, holderInfos, randomAddress, setupProtocolTest, spawnProtocol, waitForView, waitUntil,
    type ProtocolTest,
} from './common/pq-protocols';
import { readVssSession, VSS_SUCCESS } from './common/pq-sessions';
import { hasSecretShare } from './common/pq-store';
import { USAGE_PQ_PRF } from './common/ace/epoch-spec';

let test: ProtocolTest | undefined;

async function main(): Promise<void> {
    step(1, 'Localnet, the DKG packages, four nodes');
    test = await setupProtocolTest(['pke', 'secret-usage', 'pq-vss', 'pq-dkg'], 4);
    const { admin, nodes } = test;
    const ace = admin.accountAddress.toStringLong();

    step(2, 'Create the DKG session: four workers, each with its key and endpoint');
    const created = await submitOk(admin, `${ace}::pq_dkg::new_session_entry`, [
        addrsOf(nodes), USAGE_PQ_PRF, 'PQ PRF secret', randomAddress(), holderInfos(nodes),
    ]);
    const dkg = createdSession(created, 'pq_dkg');
    log(`DKG session ${dkg.toStringLong()}`);

    step(3, 'Every node runs its part');
    nodes.forEach((n) => spawnProtocol(test!, 'pq-dkg', n, dkg));
    await waitForView(`${ace}::pq_dkg::completed`, dkg, 'the DKG to complete', 600_000);

    step(4, 'All four dealers qualified, their VSS sessions succeeded, every node stored a share');
    const [sessions, qualified] = await view(`${ace}::pq_dkg::vss_sessions_and_qualified` as MoveFunction, [dkg.toStringLong()]);
    assert((qualified as boolean[]).length === 4 && (qualified as boolean[]).every(Boolean), `qualified ${JSON.stringify(qualified)}`);
    for (const [j, a] of (sessions as string[]).entries()) {
        const s = await readVssSession(test.core, AccountAddress.fromString(a, { maxMissingChars: 63 }));
        assert(s.stateCode === VSS_SUCCESS, `VSS session ${j}: state ${s.stateCode}`);
        assert(s.dealer.equals(nodes[j]!.account.accountAddress), `VSS session ${j} is dealt by node ${j}`);
    }
    // DONE needs only n - f nodes to have finished; the others persist theirs a moment later.
    for (const [i, n] of nodes.entries()) {
        await waitUntil(`node ${i} to persist its share`, () => hasSecretShare(n.stateDir), 120_000);
    }
    log('PQ DKG: four qualified dealers, four shares stored.');
}

runScenario(main, () => {
    if (test) cleanupScenario(test.processes, test.localnet);
});
