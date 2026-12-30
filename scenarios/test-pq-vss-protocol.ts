// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * PQ VSS protocol on its own (protocols §6.1; SPEC §11): one dealer shares a secret to four
 * holders. The dealer runs `network-node pq-vss-dealer`, each holder `pq-vss-recipient`.
 *
 * 1. Localnet, `pke` and `pq-vss` published, four nodes with their X-Wing keys.
 * 2. `pq_vss::new_session_entry`: dealer = node 0, holders = nodes 0..3, each listed with its key
 *    and endpoint. The session refers to nothing else on chain.
 * 3. Node 0 runs the dealer, every node a recipient. The dealer commits; each holder pulls its
 *    ciphertext from the dealer's endpoint, verifies it against the commitments and ACKs.
 * 4. The session SUCCEEDS with every position ACKed and none revealed, and every node has stored
 *    its share.
 */

import { cleanupScenario, assert, log, runScenario, step } from './common/helpers';
import { submitOk } from './common/chain';
import {
    addrsOf, createdSession, holderInfos, setupProtocolTest, spawnProtocol, waitForView, waitUntil, type ProtocolTest,
} from './common/pq-protocols';
import { readVssSession, VSS_SUCCESS } from './common/pq-sessions';
import { hasVssShare } from './common/pq-store';

let test: ProtocolTest | undefined;

async function main(): Promise<void> {
    step(1, 'Localnet, pke + pq-vss, four nodes');
    test = await setupProtocolTest(['pke', 'pq-vss'], 4);
    const { admin, nodes } = test;
    const ace = admin.accountAddress.toStringLong();

    step(2, 'Create the session: dealer node 0, holders nodes 0..3, each with its key and endpoint');
    const created = await submitOk(
        admin,
        `${ace}::pq_vss::new_session_entry`,
        [nodes[0]!.account.accountAddress, addrsOf(nodes), holderInfos(nodes)],
    );
    const session = createdSession(created, 'pq_vss');
    log(`session ${session.toStringLong()}`);

    step(3, 'Node 0 runs the dealer, every node a recipient');
    spawnProtocol(test, 'pq-vss-dealer', nodes[0]!, session);
    nodes.forEach((n) => spawnProtocol(test!, 'pq-vss-recipient', n, session));
    await waitForView(`${ace}::pq_vss::completed`, session, 'the VSS session to complete', 300_000);

    step(4, 'Every position ACKed, none revealed; every node stored its share');
    const s = await readVssSession(test.core, session);
    assert(s.stateCode === VSS_SUCCESS, `state ${s.stateCode}, expected SUCCESS`);
    assert(s.dealer.equals(nodes[0]!.account.accountAddress), 'dealer is node 0');
    assert(s.withKey.every(Boolean), 'every holder has a key in the session');
    assert(s.acks.length === 4 && s.acks.every(Boolean), `acks ${JSON.stringify(s.acks)}`);
    assert(s.revealed.every((r) => !r), `revealed ${JSON.stringify(s.revealed)}`);
    for (const [i, n] of nodes.entries()) {
        await waitUntil(`node ${i} to store its share`, () => hasVssShare(n.stateDir), 60_000);
    }
    log('PQ VSS: dealt to four holders, all ACKed, shares stored.');
}

runScenario(main, () => {
    if (test) cleanupScenario(test.processes, test.localnet);
});
