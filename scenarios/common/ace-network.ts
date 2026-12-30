// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * One-call bring-up of a PQ ACE network on a fresh localnet: fund the actors and workers,
 * publish the core, deploy the first version, write the genesis handoff (`core::initialize`),
 * activate the version and spawn one `network-node` per worker, all following the core.
 */

import { Account, AccountAddress } from '@aptos-labs/ts-sdk';
import * as ACE from '@aptos-labs/ace-sdk';
import { type ChildProcess } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { accountFromSeed, fundAccount } from './chain';
import { LOCALNET_URL, WORKER_BASE_PORT } from './config';
import { activateVersion, deployVersion, initializeCore, publishCore } from './ace/deploy';
import { genesisHandoffBcs } from './ace/handoff';
import { cleanupScenario, log, sleep } from './helpers';
import { startLocalnet } from './localnet';
import { buildRustWorkspace, spawnNetworkNode } from './network-clients';

export interface Actors {
    /** Owns the core (publishes it, signs `core::initialize`). */
    operator: Account;
    /** Deploys versions (creates their resource accounts). */
    deployer: Account;
    /** Publishes the example app whose `on_ace_prf_request` is the PRF hook. */
    appAdmin: Account;
    /** A user account with no role in the network (submits permissionless calls). */
    alice: Account;
}

export interface PqNetwork {
    localnetProc: ChildProcess;
    actors: Actors;
    core: AccountAddress;
    /** The first version. */
    version: AccountAddress;
    /** workers[i] runs node i, endpoint `workerEndpoint(i)`. */
    workers: Account[];
    processes: ChildProcess[];
    /** processesByIndex[i]: node i's process(es) (maintainer + handler when split). */
    processesByIndex: ChildProcess[][];
    /** stateDirs[i]: node i's state store directory. */
    stateDirs: string[];
    /** The SDK's deployment: the core address. */
    aceDeployment: ACE.AceDeployment;
}

export const DEFAULT_EPOCH_DURATION_SECS = 600n;

/** Node `i`'s user endpoint: where clients send requests. */
export function workerEndpoint(i: number): string {
    return `http://127.0.0.1:${WORKER_BASE_PORT + i}`;
}

/** Node `i`'s peer port, and the peer endpoint: where the other nodes pull from. */
export function workerPeerPort(i: number): number {
    return WORKER_BASE_PORT + 100 + i;
}

export function workerPeerEndpoint(i: number): string {
    return `http://127.0.0.1:${workerPeerPort(i)}`;
}

async function setupActors(): Promise<Actors> {
    const actors = {
        operator: accountFromSeed(150),
        deployer: accountFromSeed(160),
        appAdmin: accountFromSeed(170),
        alice: accountFromSeed(100),
    };
    await Promise.all(Object.values(actors).map((a) => fundAccount(a.accountAddress)));
    return actors;
}

async function setupWorkers(total: number): Promise<Account[]> {
    const workers = Array.from({ length: total }, (_, i) => accountFromSeed(10 + i));
    for (const w of workers) await fundAccount(w.accountAddress);
    return workers;
}

/** Node i: the first half run split (maintainer + handler), the rest as monoliths. */
function spawnNodes(core: AccountAddress, workers: Account[], stateDirs: string[]): ChildProcess[][] {
    return workers.map((runAs, i) => spawnNetworkNode({
        runAs,
        core,
        port: WORKER_BASE_PORT + i,
        userEndpoint: workerEndpoint(i),
        peerPort: workerPeerPort(i),
        peerEndpoint: workerPeerEndpoint(i),
        stateStore: `file://${stateDirs[i]}`,
        split: i < Math.ceil(workers.length / 2),
    }));
}

/** Genesis: publish the core, deploy the first version, initialize the core, activate. */
async function genesis(actors: Actors, workers: Account[], committee: number[], epochDurationSecs: bigint) {
    const core = await publishCore(actors.operator);
    const version = await deployVersion({ deployer: actors.deployer, core, seed: 'ace-version-1' });
    const handoff = genesisHandoffBcs({
        nodes: committee.map((i) => workers[i]!.accountAddress),
        endpoints: committee.map(workerEndpoint),
        epochDurationSecs,
    });
    await initializeCore(actors.operator, version, handoff);
    await activateVersion(version, actors.operator);
    log(`genesis: core ${core.toStringLong()} -> version ${version.toStringLong()}, committee ${committee}`);
    return { core, version };
}

/**
 * Bring up the network. `genesisCommittee`: indices of the workers in the epoch-0 committee
 * (4 to 20); the other workers run nodes too and register with the first epoch change that
 * includes them. The caller runs
 * `cleanupScenario(net.processes, net.localnetProc)` when done; on a failure here it runs here.
 */
export async function setupPqNetwork(opts: {
    totalWorkers: number;
    genesisCommittee: number[];
    epochDurationSecs?: bigint;
    /** Spawn `network-node run` for every worker (the default). Without it nothing runs the nodes,
     *  and nothing registers their endpoints. */
    spawnNodes?: boolean;
}): Promise<PqNetwork> {
    await buildRustWorkspace();
    const localnetProc = await startLocalnet();
    const processesByIndex: ChildProcess[][] = [];
    try {
        const actors = await setupActors();
        const workers = await setupWorkers(opts.totalWorkers);
        const epochDuration = opts.epochDurationSecs ?? DEFAULT_EPOCH_DURATION_SECS;
        const { core, version } = await genesis(actors, workers, opts.genesisCommittee, epochDuration);
        const stateRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ace-pq-state-'));
        const stateDirs = workers.map((_, i) => path.join(stateRoot, `worker-${i}`));
        if (opts.spawnNodes ?? true) {
            processesByIndex.push(...spawnNodes(core, workers, stateDirs));
            await sleep(2_000);
        }
        const aceDeployment = new ACE.AceDeployment({ apiEndpoint: LOCALNET_URL, contractAddr: core });
        return { localnetProc, actors, core, version, workers, processes: processesByIndex.flat(), processesByIndex, stateDirs, aceDeployment };
    } catch (e) {
        cleanupScenario(processesByIndex.flat(), localnetProc);
        throw e;
    }
}
