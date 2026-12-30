// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * The whole PQ network life, driven the way operators drive it: the operator CLI (`ace`)
 * wherever it has a command, nodes run as operators run them (workers 0..2 split into
 * maintainer + handler, 3..5 monoliths), and after every step a derivation through the example
 * app `prf-label-keys` whose output never changes once the secret exists. `deployment new` and
 * `proposal review` are interactive; they run as the functions they call below their prompts.
 *
 * 1. Genesis: `deployment new` publishes the core, deploys contract V and starts epoch 0 with
 *    workers 0..3 (1 h epochs). All six workers start their nodes. `ace network-status` shows it.
 * 2. A new secret: `ace proposal new` {a PQ secret} by node-0, `ace proposal vote` by node-1 and
 *    node-2; the DKG sets up epoch 1. Derive: out.
 * 3. Worker 4 joins: {workers 0..4, the secret retained, epochs of D}; the DKR sets up epoch 2.
 * 4. Worker 2 moves: it restarts with new user and peer endpoints and registers them. Derive
 *    (clients find worker 2 at the endpoint epoch 2 lists until the next epoch change). The
 *    operator deploys contract X (`ace contract deploy`) and vets it (`ace contract vet`).
 * 5. Scheduled resharing: nobody proposes; epoch 2 runs out and the network reshares on its own
 *    (epoch 3, D again). Every dealing of that DKR succeeded with every holder's ACK (worker 2's
 *    at its new peer endpoint) and every new holder ACKed; epoch 3 lists worker 2's new endpoint
 *    and every node serves a derivation.
 * 6. Switch to X with a member swap: node-1..4 each vet X (`ace contract vet`), then `ace proposal
 *    new` {contract X, worker 5 for worker 0, 1 h epochs} by node-1, then at once `proposal
 *    review` + vote by node-2 and `ace proposal vote` by node-3 and node-4. DKR in V, handover,
 *    the nodes activate X.
 * 7. An epoch change inside X: `ace proposal new` by node-5, votes by node-1..3. V's
 *    `network::touch` aborts (E_NOT_CURRENT).
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';

import { contractAddress } from '../cli/src/contract/deploy.js';
import { submitExpectAbort } from './common/chain';
import { USAGE_PQ_PRF } from './common/ace/epoch-spec';
import { waitForEpoch, waitForHandover, waitForScheduledEpochChange } from './common/ace/governance';
import { currentVersion, isActive, longHex, nodeAddrs, readNetwork, readStateView, registeredEndpoints } from './common/ace/read';
import type { StateView } from './common/ace/state-view';
import { assert, cleanupScenario, hex, log, runScenario, sameBytes, step, waitFor } from './common/helpers';
import { deriveArgs, endpointsOf, restartNode, setupLifecycle, type Lifecycle } from './common/lifecycle';
import { ace, contractVets, DEPLOYMENT_ALIAS, PQ_PRF_PRIMITIVE, proposalNew, proposalVotes, type ProposalFile } from './common/operator-cli';
import { reviewAndVote } from './common/operator-steps';
import { assertEpochKeys } from './common/pq';
import { pqDeriveEventually, waitForAllSharesReady } from './common/pq-derive';
import { assertDkrFullyAcked } from './common/pq-sessions';

const HOUR = 3600n;
/** Epochs from step 3 on, until the switch: one of them runs out (step 5); the next must last
 *  through step 6's proposal and its vetting by four nodes. */
const D = 600n;
const X_SEED = 'lifecycle-contract-2';
const NOT_CURRENT = /E_NOT_CURRENT|0x3000a/;

let l: Lifecycle | undefined;

const addrs = (lc: Lifecycle, idx: number[]): AccountAddress[] => idx.map((i) => lc.workers[i]!.accountAddress);

/** `proposalNew` by `proposer`, then `voters` vote; waits for the epoch it sets up. */
async function passProposal(lc: Lifecycle, proposer: number, voters: number[], p: ProposalFile): Promise<StateView> {
    const before = await readNetwork(lc.core);
    const session = await proposalNew(lc.cli, proposer, p);
    await proposalVotes(lc.cli, session, voters);
    return waitForEpoch(lc.core, before.epoch + 1n, 360_000);
}

/** The epoch: committee `idx` with keys, `secs`-long epochs, the one PQ secret `keypairId`. */
function assertEpoch(lc: Lifecycle, s: StateView, idx: number[], secs: bigint, keypairId?: AccountAddress): void {
    assert(JSON.stringify(longHex(nodeAddrs(s))) === JSON.stringify(longHex(addrs(lc, idx))), `epoch ${s.epoch}: committee is not workers ${idx}`);
    assert(s.epochDurationMicros === secs * 1_000_000n, `epoch ${s.epoch} lasts ${s.epochDurationMicros} µs, not ${secs} s`);
    assert(s.secrets.length === 1 && s.secrets[0]!.expectedUsage === USAGE_PQ_PRF, `epoch ${s.epoch}: ${s.secrets.length} secrets`);
    assert(!keypairId || s.secrets[0]!.keypairId.equals(keypairId), `epoch ${s.epoch}: the secret was not retained`);
    assertEpochKeys(s);
    log(`epoch ${s.epoch} (contract ${s.version.toStringLong().slice(0, 10)}…): workers ${idx}, ${secs} s epochs`);
}

/** Derive through the app; once `out` exists, the output must equal it. */
async function deriveSame(lc: Lifecycle, keypairId: AccountAddress, out: Uint8Array | undefined, what: string): Promise<Uint8Array> {
    const got = await pqDeriveEventually(deriveArgs(lc, keypairId), 120_000);
    if (out) assert(sameBytes(got, out), `${what}: the output changed: ${hex(got)} vs ${hex(out)}`);
    log(`${what}: derive -> ${hex(got).slice(0, 18)}…`);
    return got;
}

async function networkStatusShows(lc: Lifecycle, contract: AccountAddress, epoch: bigint): Promise<void> {
    const out = await ace(lc.cli, ['network-status', '-p', DEPLOYMENT_ALIAS]);
    assert(out.includes(`ACE contract : ${contract.toStringLong()}`) && out.includes(`Epoch ${epoch}`), 'ace network-status shows the network');
}

/** `contract deploy` X by the operator, then `contract vet` X; X waits for a proposal. */
async function deployAndVetX(lc: Lifecycle): Promise<AccountAddress> {
    await ace(lc.cli, ['contract', 'deploy', '--seed', X_SEED, '--yes', '-p', DEPLOYMENT_ALIAS]);
    const x = AccountAddress.fromString(contractAddress(lc.operator.accountAddress, X_SEED));
    assert(!(await isActive(x)) && (await currentVersion(lc.core)).equals(lc.v), 'X waits: the core still points at V');
    await ace(lc.cli, ['contract', 'vet', x.toStringLong(), '-p', DEPLOYMENT_ALIAS]);
    return x;
}

async function steps1to3(lc: Lifecycle): Promise<{ keypairId: AccountAddress; out: Uint8Array }> {
    await networkStatusShows(lc, lc.v, 0n);
    step(2, 'A new secret: ace proposal new by node-0, ace proposal vote by node-1 and node-2; DKG; derive');
    const base = { contract: lc.v, secretsToRetain: [], newSecrets: [] };
    const e1 = await passProposal(lc, 0, [1, 2], { ...base, description: 'a PQ secret', nodes: addrs(lc, [0, 1, 2, 3]), epochDurationSecs: HOUR, newSecrets: [PQ_PRF_PRIMITIVE] });
    assertEpoch(lc, e1, [0, 1, 2, 3], HOUR);
    const keypairId = e1.secrets[0]!.keypairId;
    const out = await deriveSame(lc, keypairId, undefined, 'epoch 1');
    step(3, `Worker 4 joins: {workers 0..4, the secret retained, epochs of ${D} s}; DKR; derive`);
    const e2 = await passProposal(lc, 1, [2, 3], { ...base, description: 'worker 4 joins', nodes: addrs(lc, [0, 1, 2, 3, 4]), epochDurationSecs: D, secretsToRetain: [keypairId] });
    assertEpoch(lc, e2, [0, 1, 2, 3, 4], D, keypairId);
    await deriveSame(lc, keypairId, out, 'epoch 2');
    return { keypairId, out };
}

async function steps4to5(lc: Lifecycle, keypairId: AccountAddress, out: Uint8Array): Promise<AccountAddress> {
    step(4, 'Worker 2 restarts with new user and peer endpoints; derive; the operator deploys and vets X');
    const moved = endpointsOf(2, true);
    await restartNode(lc, 2, moved);
    await waitFor('worker 2 to register its new endpoints', async () => {
        const { user, peer } = await registeredEndpoints(lc.core, lc.workers[2]!.accountAddress);
        return user === moved.userEndpoint && peer === moved.peerEndpoint;
    }, 60_000, 2_000);
    await deriveSame(lc, keypairId, out, 'worker 2 moved');
    const x = await deployAndVetX(lc);
    step(5, 'Scheduled resharing: epoch 2 runs out, the network reshares on its own');
    const e2 = await readNetwork(lc.core);
    const info = await waitForScheduledEpochChange(lc.core, e2);
    assert(JSON.stringify(longHex(info.nxtNodes)) === JSON.stringify(longHex(nodeAddrs(e2))), 'the resharing keeps the committee');
    const e3 = await waitForEpoch(lc.core, 3n, 360_000);
    assertEpoch(lc, e3, [0, 1, 2, 3, 4], D, keypairId);
    assert(e3.nodes[2]!.endpoint === moved.userEndpoint, `epoch 3 lists worker 2 at ${e3.nodes[2]!.endpoint}`);
    await assertDkrFullyAcked(lc.v, e3.secrets[0]!.session);
    await waitForAllSharesReady(deriveArgs(lc, keypairId), 5, 120_000);
    await deriveSame(lc, keypairId, out, 'epoch 3');
    return x;
}

async function steps6to7(lc: Lifecycle, x: AccountAddress, keypairId: AccountAddress, out: Uint8Array): Promise<void> {
    step(6, 'Switch to X, worker 5 for worker 0: node-1..4 vet X; proposal new by node-1; review by node-2, votes by node-3 and node-4');
    const e3 = await readNetwork(lc.core);
    const next = { contract: x, nodes: addrs(lc, [1, 2, 3, 4, 5]), epochDurationSecs: HOUR, secretsToRetain: [keypairId], newSecrets: [] };
    await contractVets(lc.cli, x, [1, 2, 3, 4]);
    const session = await proposalNew(lc.cli, 1, { ...next, description: 'switch to X; worker 5 replaces worker 0' });
    await Promise.all([reviewAndVote(lc.cli.nodes[2]!, session), proposalVotes(lc.cli, session, [3, 4])]);
    const left = Number((e3.epochStartTimeMicros + e3.epochDurationMicros) / 1000n) - Date.now();
    log(`the switch passed ${Math.round(left / 1000)} s before epoch 3 would have run out`);
    const v = await waitForHandover(lc.core, lc.v, x, 360_000);
    assert(v.successor.equals(x) && v.epoch === 4n, `V ended in epoch ${v.epoch}, successor ${v.successor.toStringLong()}`);
    await waitFor('the nodes to activate X', () => isActive(x), 60_000);
    const e4 = await readStateView(x);
    assertEpoch(lc, e4, [1, 2, 3, 4, 5], HOUR, keypairId);
    await networkStatusShows(lc, x, 4n);
    await deriveSame(lc, keypairId, out, 'epoch 4 in X');
    step(7, 'An epoch change inside X: proposal new by node-5, votes by node-1..3; V is read-only');
    const e5 = await passProposal(lc, 5, [1, 2, 3], { ...next, description: 'reshare in X' });
    assert(e5.version.equals(x) && e5.previousEpochChange.equals(e4.epochChange), 'epoch 5 follows epoch 4 in X');
    assertEpoch(lc, e5, [1, 2, 3, 4, 5], HOUR, keypairId);
    await deriveSame(lc, keypairId, out, 'epoch 5 in X');
    await submitExpectAbort(lc.alice, `${lc.v.toStringLong()}::network::touch`, [], NOT_CURRENT, 'V::network::touch');
}

async function main(): Promise<void> {
    step(1, 'Genesis: deployment new (V, workers 0..3), six nodes start; ace network-status');
    l = await setupLifecycle({ totalWorkers: 6, genesis: [0, 1, 2, 3], epochDurationSecs: Number(HOUR) });
    const { keypairId, out } = await steps1to3(l);
    const x = await steps4to5(l, keypairId, out);
    await steps6to7(l, x, keypairId, out);
    log('Full lifecycle: genesis, a DKG, a join, a move, a scheduled resharing, a contract switch with a swap and an epoch change in X; the output never changed.');
}

runScenario(main, () => {
    if (l) cleanupScenario(l.processes, l.localnetProc);
});
