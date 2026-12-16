// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Switching the network to another version (protocols §2, design §9): the core keeps its
 * address, the PQ secret keeps its value, the old version becomes read-only.
 *
 * 1. Localnet, core + version V (seed "ace-version-1"), genesis committee of 4 nodes; a fifth
 *    node runs without an endpoint on chain.
 * 2. PQ DKG in V; derive x → out.
 * 3. Another deployer deploys version X (same code, seed "ace-version-2"): X is not active and
 *    the core still points at V.
 * 4. Worker 4 registers its endpoint in V; a node proposes {version X, worker 0 swapped for
 *    worker 4, the secret retained}; the others approve. The DKR runs in V.
 * 5. At DONE V hands over: `core::current() == X`, V's view names X as successor.
 * 6. The nodes activate X on their own (every committee member submits `X::network::activate()`
 *    while X is pending); a second activation aborts. X's view shows the epoch V ended in: same
 *    committee, endpoints, epoch keys, secrets and epoch change. Derive x → out.
 * 7. An epoch change inside X (version X, same committee, secret retained); derive x → out.
 * 8. V's entry functions abort (`ace::live` E_NOT_LIVE, 0x30001); its views stay readable.
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';

import { accountFromSeed, fundAccount, submitExpectAbort, toAddr, view } from './common/chain';
import { activateVersion, deployVersion } from './common/ace/deploy';
import { proposeAndApprove, registerEndpoint, specFrom, waitForHandover } from './common/ace/governance';
import { currentVersion, isActive, longHex, nodeAddrs, readNetwork, readStateView } from './common/ace/read';
import type { StateView } from './common/ace/state-view';
import { setupPqNetwork, workerEndpoint, type PqNetwork } from './common/ace-network';
import { assert, cleanupScenario, hex, log, runScenario, sameBytes, step, waitFor } from './common/helpers';
import { assertEpochKeys, deployOriginContract, runEpochChange, runPqDkg } from './common/pq';
import { pqDeriveEventually, type DeriveArgs } from './common/pq-derive';

/** Long enough that no scheduled resharing starts during the run: every epoch change here is
 *  proposed, and deploying X takes a few minutes. */
const EPOCH_SECS = 1800n;
const NOT_LIVE = /E_NOT_LIVE|0x30001/;

let net: PqNetwork | undefined;

/** Canonical JSON for comparing parsed views (addresses long hex, bytes hex, u64 decimal). */
const json = (v: unknown) => JSON.stringify(v, (_, x) => {
    if (typeof x === 'bigint') return x.toString();
    if (x instanceof AccountAddress) return x.toStringLong();
    if (x instanceof Uint8Array) return hex(x);
    return x;
});

/** X's first epoch is exactly the epoch V handed over. */
function assertSameEpoch(x: StateView, v: StateView): void {
    assert(x.successor.equals(AccountAddress.ZERO), 'X has no successor');
    assert(x.epoch === v.epoch, `epoch ${x.epoch} in X, ${v.epoch} in V`);
    assert(x.epochStartTimeMicros === v.epochStartTimeMicros && x.epochDurationMicros === v.epochDurationMicros, 'epoch timing carried over');
    assert(x.epochChange.equals(v.epochChange) && x.previousEpochChange.equals(v.previousEpochChange), 'epoch changes carried over');
    assert(x.nodes.length === v.nodes.length, `${x.nodes.length} nodes in X, ${v.nodes.length} in V`);
    x.nodes.forEach((n, i) => {
        assert(json(n) === json(v.nodes[i]), `node ${i} (${n.addr.toStringLong()}): address, endpoint and epoch key carried over`);
    });
    assert(json(x.secrets) === json(v.secrets), `secrets carried over: ${json(x.secrets)} vs ${json(v.secrets)}`);
}

async function deploySecondVersion(network: PqNetwork): Promise<AccountAddress> {
    const deployer2 = accountFromSeed(180);
    await fundAccount(deployer2.accountAddress);
    const x = await deployVersion({ deployer: deployer2, core: network.core, seed: 'ace-version-2' });
    assert(!x.equals(network.version), 'X and V are different addresses');
    assert(!(await isActive(x)), 'X is not active before the core points at it');
    assert((await currentVersion(network.core)).equals(network.version), 'the core still points at V');
    const [deployer] = await view(`${x.toStringLong()}::network::deployer`);
    assert(toAddr(deployer).equals(deployer2.accountAddress), 'X records its deployer');
    return x;
}

/** Propose {version X, worker 0 swapped for worker 4, secrets retained} in V; wait for the handover. */
async function switchTo(network: PqNetwork, x: AccountAddress, keypairId: AccountAddress): Promise<StateView> {
    await registerEndpoint(network.core, network.workers[4]!, workerEndpoint(4));
    const before = await readNetwork(network.core);
    const nodes = [1, 2, 3, 4].map((i) => network.workers[i]!.accountAddress);
    const spec = specFrom(before, { version: x, nodes });
    await proposeAndApprove({ core: network.core, pool: network.workers, spec, description: 'switch to X' });
    const v = await waitForHandover(network.core, network.version, x, 360_000);
    assert(v.successor.equals(x), `V's successor is ${v.successor}, expected X`);
    assert(v.epoch === before.epoch + 1n, `V ended in epoch ${v.epoch}, expected ${before.epoch + 1n}`);
    assert(json(longHex(nodeAddrs(v))) === json(longHex(nodes)), 'the new committee is workers 1..4');
    assert(v.secrets.some((s) => s.keypairId.equals(keypairId)), 'the PQ secret is retained');
    assert(!v.epochChange.equals(before.epochChange), 'the DKR in V set up the new epoch');
    assertEpochKeys(v);
    return v;
}

/** The nodes activate X on their own; X's first state is the epoch V handed over. */
async function waitForActivation(network: PqNetwork, x: AccountAddress, v: StateView): Promise<StateView> {
    await waitFor('the nodes activate X', () => isActive(x), 60_000);
    log('X activated by a node');
    assert(!(await activateVersion(x, network.actors.alice)), 'X activates only once');
    const state = await readStateView(x);
    assert(state.version.equals(x), 'X\'s view is X\'s');
    assertSameEpoch(state, v);
    return state;
}

/** Every entry function of V aborts with E_NOT_LIVE; V's view still reads the epoch it ended in. */
async function assertReadOnly(network: PqNetwork, v: StateView): Promise<void> {
    const at = v.version.toStringLong();
    await submitExpectAbort(network.actors.alice, `${at}::network::touch`, [], NOT_LIVE, 'V::network::touch');
    const register = `${at}::worker_config::register_endpoint` as const;
    await submitExpectAbort(network.workers[0]!, register, [workerEndpoint(0)], NOT_LIVE, 'V::register_endpoint');
    const after = await readStateView(v.version);
    assert(after.successor.equals(v.successor) && after.epoch === v.epoch, 'V\'s view is unchanged');
}

async function main(): Promise<void> {
    step(1, 'Localnet, core + version V, genesis committee = workers 0..3, worker 4 idle');
    net = await setupPqNetwork({ totalWorkers: 5, genesisCommittee: [0, 1, 2, 3], epochDurationSecs: EPOCH_SECS });
    const contractId = await deployOriginContract(net.actors.appAdmin);

    step(2, 'PQ DKG in V, derive x');
    const keypairId = await runPqDkg(net);
    const args: DeriveArgs = {
        aceDeployment: net.aceDeployment, keypairId, contractId,
        label: new TextEncoder().encode('switch-me'), owner: net.actors.alice, nonce: '',
    };
    const out = await pqDeriveEventually({ ...args, nonce: 'vs-0' });
    console.log(`  out = ${hex(out)}`);

    step(3, 'Deploy version X (another deployer, another seed)');
    const x = await deploySecondVersion(net);

    step(4, 'Propose {version X, swap worker 0 for worker 4, retain the secret}; DKR in V; handover');
    const v = await switchTo(net, x, keypairId);

    step(5, 'The nodes activate X; it continues from the handoff; derive x');
    const xState = await waitForActivation(net, x, v);
    const out1 = await pqDeriveEventually({ ...args, nonce: 'vs-1' }, 120_000);
    assert(sameBytes(out1, out), `output changed across the switch: ${hex(out1)} vs ${hex(out)}`);

    step(6, 'An epoch change inside X; derive x');
    const { after } = await runEpochChange(net, {}, { description: 'reshare in X', timeoutMs: 300_000 });
    assert(after.version.equals(x) && after.epoch === xState.epoch + 1n, `X moved to epoch ${after.epoch}`);
    assert(after.previousEpochChange.equals(xState.epochChange), 'X\'s first epoch change follows the one V handed over');
    assertEpochKeys(after);
    const out2 = await pqDeriveEventually({ ...args, nonce: 'vs-2' });
    assert(sameBytes(out2, out), `output changed across the epoch change in X: ${hex(out2)} vs ${hex(out)}`);

    step(7, 'V is read-only');
    await assertReadOnly(net, v);

    log('Version switch: the core moved V -> X, the secret kept its value through the handover and an epoch change in X, and V is read-only.');
}

runScenario(main, () => {
    if (net) cleanupScenario(net.processes, net.localnetProc);
});
