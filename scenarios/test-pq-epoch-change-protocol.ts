// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * One node's side of an epoch-change attempt on its own (protocols §4, §6.5): `network-node
 * pq-epoch-change` registers the node's epoch key with the attempt, runs the DKGs and DKRs the
 * attempt creates, and ends when the attempt is over. No maintainer runs: the scenario registers
 * the nodes' endpoints, starts each attempt with a proposal and `network::touch`, and keeps
 * touching while it runs (what the maintainers do in their slots).
 *
 * 1. Localnet, core + version, genesis committee = workers 0..3, five workers. Nothing runs
 *    `network-node run`; each worker registers its endpoints in `worker_config`.
 * 2. Attempt S1, a new secret: node 0 proposes {new PQ secret}, the others approve, a touch starts
 *    S1. Nodes 0..3 run `pq-epoch-change --role incoming --tag S1`.
 * 3. S1 is DONE and set up epoch 1: each node registered its key with S1 and the epoch lists it;
 *    the secret is held from S1's DKG and every node stored its share; every process ended on its
 *    own with exit code 0.
 * 4. Attempt S2, a resharing to another committee: {nodes 1..4, the secret retained}. Nodes 0..3
 *    run `--role source` (node 0, which leaves, with `--register`), nodes 1..4 `--role incoming`
 *    (nodes 1..3 run both, as two processes over one store), all with `--tag S2 --old-tag S1`.
 * 5. S2 is DONE and set up epoch 2: all five nodes registered with S2; the committee is 1..4 with
 *    their keys; the secret is held from S2's DKR and nodes 1..4 stored its share (node 4 for the
 *    first time); every session directory carries a tag; every process ended on its own (exit 0).
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';
import { type ChildProcess } from 'child_process';

import { USAGE_PQ_PRF } from './common/ace/epoch-spec';
import { longHex } from './common/ace/read';
import type { StateView } from './common/ace/state-view';
import { setupPqNetwork, type PqNetwork } from './common/ace-network';
import { view, type MoveFunction } from './common/chain';
import { assert, cleanupScenario, log, runScenario, sleep, step } from './common/helpers';
import { assertEpochKeys, assertSessionMaterialTagged } from './common/pq';
import { registerEndpoints, spawnEpochChange, startAttempt, touchUntilEpoch } from './common/pq-epoch-change';
import { exited } from './common/pq-protocols';
import { DKR_DONE, readDkrSession } from './common/pq-sessions';
import { hasOutputShare } from './common/pq-store';

const GENESIS = [0, 1, 2, 3];
const NEXT = [1, 2, 3, 4];

let net: PqNetwork | undefined;

/** Every process ends on its own, with exit code 0, once the attempt is over. */
async function endedOnTheirOwn(procs: ChildProcess[], what: string): Promise<void> {
    const codes = await Promise.race([Promise.all(procs.map(exited)), sleep(120_000).then(() => undefined)]);
    assert(codes !== undefined, `${what}: not every pq-epoch-change process ended within 120 s`);
    assert(codes.every((c) => c === 0), `${what}: exit codes ${JSON.stringify(codes)}`);
    log(`${what}: all ${procs.length} pq-epoch-change processes ended with exit code 0`);
}

async function assertRegistered(network: PqNetwork, session: AccountAddress, indices: number[]): Promise<void> {
    const fn = `${network.version.toStringLong()}::epoch_change::registered` as MoveFunction;
    for (const i of indices) {
        const [registered] = await view(fn, [session.toStringLong(), network.workers[i]!.accountAddress.toStringLong()]);
        assert(registered === true, `worker ${i} did not register with ${session.toStringLong()}`);
    }
}

/** The epoch `ec` set up: its committee is `indices`, each with an epoch key, and one secret. */
function assertEpoch(network: PqNetwork, state: StateView, ec: AccountAddress, indices: number[]): void {
    assert(state.epochChange.equals(ec), `epoch ${state.epoch} was set up by ${state.epochChange.toStringLong()}`);
    const want = longHex(indices.map((i) => network.workers[i]!.accountAddress));
    assert(JSON.stringify(longHex(state.nodes.map((n) => n.addr))) === JSON.stringify(want), `committee of epoch ${state.epoch}`);
    assertEpochKeys(state);
    assert(state.secrets.length === 1 && state.secrets[0]!.expectedUsage === USAGE_PQ_PRF, `secrets ${state.secrets.length}`);
}

async function main(): Promise<void> {
    step(1, 'Localnet, core + version, genesis committee = workers 0..3, five workers; no maintainers');
    net = await setupPqNetwork({ totalWorkers: 5, genesisCommittee: GENESIS, epochDurationSecs: 3600n, spawnNodes: false });
    await registerEndpoints(net);

    step(2, 'Attempt S1 (a new secret); nodes 0..3 run pq-epoch-change --role incoming');
    const s1 = await startAttempt(net, { newSecrets: [{ expectedUsage: USAGE_PQ_PRF, note: 'PQ PRF secret' }] }, 'new secret');
    const p1 = GENESIS.map((i) => spawnEpochChange(net!, i, s1, 'incoming'));
    const e1 = await touchUntilEpoch(net, 1n, 600_000);

    step(3, 'S1 is DONE: keys registered, the DKG share stored on every node, the processes ended');
    await assertRegistered(net, s1, GENESIS);
    assertEpoch(net, e1, s1, GENESIS);
    const dkg = e1.secrets[0]!;
    assert(dkg.session.equals(dkg.keypairId), 'the secret is held from the DKG that created it');
    GENESIS.forEach((i) => assert(hasOutputShare(net!.stateDirs[i]!, dkg.session), `worker ${i} has no DKG share`));
    await endedOnTheirOwn(p1, 'S1');

    step(4, 'Attempt S2 (reshare to nodes 1..4); old committee --role source, new committee --role incoming');
    const s2 = await startAttempt(net, { nodes: NEXT.map((i) => net!.workers[i]!.accountAddress) }, 'reshare to 1..4');
    const p2 = [
        ...GENESIS.map((i) => spawnEpochChange(net!, i, s2, 'source', { register: !NEXT.includes(i), oldEc: s1 })),
        ...NEXT.map((i) => spawnEpochChange(net!, i, s2, 'incoming', { oldEc: s1 })),
    ];
    const e2 = await touchUntilEpoch(net, 2n, 900_000);

    step(5, 'S2 is DONE: all five registered, the DKR share stored on nodes 1..4, the processes ended');
    await assertRegistered(net, s2, [...GENESIS, 4]);
    assertEpoch(net, e2, s2, NEXT);
    assert(e2.previousEpochChange.equals(s1), 'the previous epoch change is S1');
    const dkr = e2.secrets[0]!;
    assert(dkr.keypairId.equals(dkg.keypairId) && !dkr.session.equals(dkg.session), 'the secret is held from a new (DKR) session');
    assert((await readDkrSession(net.version, dkr.session)).stateCode === DKR_DONE, 'the DKR is DONE');
    NEXT.forEach((i) => assert(hasOutputShare(net!.stateDirs[i]!, dkr.session), `worker ${i} has no DKR share`));
    await endedOnTheirOwn(p2, 'S2');
    assertSessionMaterialTagged(net);
    log('pq-epoch-change: two attempts (a DKG, then a DKR to another committee) run without maintainers, and each process ended with its attempt.');
}

runScenario(main, () => {
    if (net) cleanupScenario(net.processes, net.localnetProc);
});
