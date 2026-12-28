// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * The network of `test-pq-full-lifecycle`: a localnet deployment made as `ace deployment new`
 * makes it, the operator's and the nodes' CLI profiles, one node per worker run as operators run
 * them (the first half split into maintainer + handler, the rest monoliths), and the example app
 * the scenario derives through.
 */

import { Account, AccountAddress, Ed25519PrivateKey } from '@aptos-labs/ts-sdk';
import * as ACE from '@aptos-labs/ace-sdk';
import { type ChildProcess } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { accountFromSeed, fundAccount } from './chain';
import { LOCALNET_URL, WORKER_BASE_PORT } from './config';
import { cleanupScenario } from './helpers';
import { startLocalnet } from './localnet';
import { buildRustWorkspace, spawnNetworkNode } from './network-clients';
import { writeProfiles, type OperatorCli } from './operator-cli';
import { deploymentNew } from './operator-steps';
import type { DeriveArgs } from './pq-derive';
import { setupPrfApp } from './prf-app';
import { stopAll } from './pq-protocols';

export interface Lifecycle {
    localnetProc: ChildProcess;
    operator: Account;
    /** A user account with no role in the network. */
    alice: Account;
    workers: Account[];
    stateDirs: string[];
    /** nodes[i]: worker i's running processes. */
    nodes: ChildProcess[][];
    /** Every process ever started, for the cleanup. */
    processes: ChildProcess[];
    cli: OperatorCli;
    core: AccountAddress;
    /** The first version. */
    v: AccountAddress;
    app: { contractId: ACE.ContractID; labelKey: Ed25519PrivateKey; label: Uint8Array };
    aceDeployment: ACE.AceDeployment;
}

export interface Endpoints {
    port: number;
    userEndpoint: string;
    peerPort: number;
    peerEndpoint: string;
}

/** Worker i's endpoints; `moved`: the ones it moves to (other ports). */
export function endpointsOf(i: number, moved = false): Endpoints {
    const port = WORKER_BASE_PORT + (moved ? 50 : 0) + i;
    const peerPort = WORKER_BASE_PORT + (moved ? 150 : 100) + i;
    return { port, userEndpoint: `http://127.0.0.1:${port}`, peerPort, peerEndpoint: `http://127.0.0.1:${peerPort}` };
}

/** Start worker i's node; workers in the first half of `l.workers` run split. */
export function startNode(l: Lifecycle, i: number, endpoints: Endpoints = endpointsOf(i)): void {
    const split = i < Math.ceil(l.workers.length / 2);
    const procs = spawnNetworkNode({ runAs: l.workers[i]!, core: l.core, stateStore: `file://${l.stateDirs[i]}`, split, ...endpoints });
    l.nodes[i] = procs;
    l.processes.push(...procs);
}

/** Stop worker i's node and start it again, same account and state store, at `endpoints`. */
export async function restartNode(l: Lifecycle, i: number, endpoints: Endpoints): Promise<void> {
    await stopAll(l.nodes[i]!);
    startNode(l, i, endpoints);
}

/** The derivation the scenario repeats: label `lifecycle` of the app, with secret `keypairId`. */
export function deriveArgs(l: Lifecycle, keypairId: AccountAddress): DeriveArgs {
    return { aceDeployment: l.aceDeployment, keypairId, ...l.app };
}

/**
 * Localnet; `deployment new` with workers `genesis` as the first committee; the profiles; a node
 * for each of `totalWorkers` workers (those outside the committee register their endpoints and
 * wait); the example app with one label.
 */
export async function setupLifecycle(opts: { totalWorkers: number; genesis: number[]; epochDurationSecs: number }): Promise<Lifecycle> {
    await buildRustWorkspace();
    const localnetProc = await startLocalnet();
    let l: Lifecycle | undefined;
    try {
        const [operator, appAdmin, alice] = [accountFromSeed(150), accountFromSeed(170), accountFromSeed(100)];
        const workers = Array.from({ length: opts.totalWorkers }, (_, i) => accountFromSeed(10 + i));
        for (const a of [operator, appAdmin, alice, ...workers]) await fundAccount(a.accountAddress);
        const members = opts.genesis.map((i) => ({ addr: workers[i]!.accountAddress.toStringLong(), endpoint: endpointsOf(i).userEndpoint }));
        const { core, version, release } = await deploymentNew(operator, members, opts.epochDurationSecs);
        const cli = writeProfiles({ core, operator, workers, release });
        const stateRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ace-pq-state-'));
        const label = new TextEncoder().encode('lifecycle');
        const app = { ...(await setupPrfApp(appAdmin, [label])), label };
        const aceDeployment = new ACE.AceDeployment({ apiEndpoint: LOCALNET_URL, contractAddr: core });
        l = {
            localnetProc, operator, alice, workers, stateDirs: workers.map((_, i) => path.join(stateRoot, `worker-${i}`)),
            nodes: [], processes: [], cli, core, v: version, app, aceDeployment,
        };
        for (const i of workers.keys()) startNode(l, i);
        return l;
    } catch (e) {
        cleanupScenario(l?.processes ?? [], localnetProc);
        throw e;
    }
}
