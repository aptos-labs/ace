// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * PQ VSS dual (two-segment) session on its own (protocols §6.2): one dealer shares one mask to two
 * overlapping committees at once, as an old holder does in a DKR. The dealer runs
 * `network-node pq-vss-dealer`, each holder `pq-vss-recipient` (one process for all of its
 * positions).
 *
 * 1. Localnet, `pke` and `pq-vss` published, five nodes with their X-Wing keys.
 * 2. `pq_vss::new_dual_session_entry`: dealer = node 0, old holders = nodes 0..3 (positions 0..3),
 *    new holders = nodes 1..4 (positions 4..7), each listed with its key. Nodes 1..3 hold one
 *    position in each segment. The layout is (n, t, n', t') = (4, 2, 4, 2).
 * 3. Node 0 runs the dealer, every node a recipient. The dealer commits; each holder pulls the
 *    ciphertext of each of its positions from the dealer, verifies it against the commitments and
 *    `z_hash`, stores it and ACKs that position (`on_share_holder_ack_at`).
 * 4. The session SUCCEEDS with all eight positions ACKed and none revealed; every old holder has
 *    stored its first-segment share and every new holder its second-segment share.
 */

import { assert, cleanupScenario, log, runScenario, step } from './common/helpers';
import { submitOk, view, type MoveFunction } from './common/chain';
import {
    addrsOf, createdSession, holderInfos, setupProtocolTest, spawnProtocol, waitForView, type ProtocolTest,
} from './common/pq-protocols';
import { readVssSession, VSS_SUCCESS } from './common/pq-sessions';
import { hasVssShareAt } from './common/pq-store';

let test: ProtocolTest | undefined;

async function main(): Promise<void> {
    step(1, 'Localnet, pke + pq-vss, five nodes');
    test = await setupProtocolTest(['pke', 'pq-vss'], 5);
    const { admin, nodes } = test;
    const ace = test.core.toStringLong();
    const [oldNodes, newNodes] = [nodes.slice(0, 4), nodes.slice(1, 5)];

    step(2, 'Create the dual session: dealer node 0, old holders nodes 0..3, new holders nodes 1..4');
    const created = await submitOk(admin, `${ace}::pq_vss::new_dual_session_entry`, [
        nodes[0]!.account.accountAddress, addrsOf(oldNodes), addrsOf(newNodes), holderInfos([...oldNodes, ...newNodes]),
    ]);
    const session = createdSession(created, 'pq_vss');
    log(`session ${session.toStringLong()}`);
    const layout = (await view(`${ace}::pq_vss::dual_layout` as MoveFunction, [session.toStringLong()])).map(Number);
    assert(JSON.stringify(layout) === '[4,2,4,2]', `dual layout ${JSON.stringify(layout)}, expected (4, 2, 4, 2)`);

    step(3, 'Node 0 runs the dealer, every node a recipient');
    spawnProtocol(test, 'pq-vss-dealer', nodes[0]!, session);
    nodes.forEach((n) => spawnProtocol(test!, 'pq-vss-recipient', n, session));
    await waitForView(`${ace}::pq_vss::completed`, session, 'the dual VSS session to complete', 300_000);

    step(4, 'Every position of both segments ACKed, none revealed; every holder stored its shares');
    const s = await readVssSession(test.core, session);
    assert(s.stateCode === VSS_SUCCESS, `state ${s.stateCode}, expected SUCCESS`);
    assert(s.dealer.equals(nodes[0]!.account.accountAddress), 'dealer is node 0');
    const holders = [...oldNodes, ...newNodes].map((n) => n.account.accountAddress.toStringLong());
    assert(JSON.stringify(s.holders.map((h) => h.toStringLong())) === JSON.stringify(holders), 'positions: old segment, then new');
    assert(s.withKey.length === 8 && s.withKey.every(Boolean), 'every position has a key in the session');
    assert(s.acks.length === 8 && s.acks.every(Boolean), `acks ${JSON.stringify(s.acks)}`);
    assert(s.revealed.every((r) => !r), `revealed ${JSON.stringify(s.revealed)}`);
    // A holder stores a position's share before it ACKs it.
    oldNodes.forEach((n, i) => {
        assert(hasVssShareAt(n.stateDir, 'dvss-1st-holders', session, i), `old holder node ${i}: no share at position ${i}`);
    });
    newNodes.forEach((n, k) => {
        assert(hasVssShareAt(n.stateDir, 'dvss-2nd-holders', session, 4 + k), `new holder node ${k + 1}: no share at position ${4 + k}`);
    });
    log('PQ dual VSS: one dealing to two overlapping committees, all eight positions ACKed, shares stored.');
}

runScenario(main, () => {
    if (test) cleanupScenario(test.processes, test.localnet);
});
