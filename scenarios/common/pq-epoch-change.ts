// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Epoch-change attempts run by `network-node pq-epoch-change` alone, without maintainers
 * (`test-pq-epoch-change-protocol`). The scenario does what a maintainer does around that
 * command: it registers each node's endpoints, starts an attempt (a proposal, then
 * `network::touch`), keeps calling `network::touch` while the attempt runs, and starts
 * `pq-epoch-change` for each node with the attempt's tags.
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';
import { type ChildProcess } from 'child_process';

import { submitOk, submitTxn } from './chain';
import { type EpochSpec } from './ace/epoch-spec';
import { proposeAndApprove, specFrom } from './ace/governance';
import { readNetwork } from './ace/read';
import type { StateView } from './ace/state-view';
import { workerEndpoint, workerPeerEndpoint, workerPeerPort, type PqNetwork } from './ace-network';
import { log, sleep, waitFor } from './helpers';
import { spawnProtocol } from './pq-protocols';

/** Each worker registers its user and peer endpoints in `worker_config`, as a node does at
 *  startup. */
export async function registerEndpoints(net: PqNetwork): Promise<void> {
    const fn = `${net.core.toStringLong()}::worker_config::register_endpoints` as const;
    for (const [i, w] of net.workers.entries()) await submitOk(w, fn, [workerEndpoint(i), workerPeerEndpoint(i)]);
}

/** One `network::touch` of the current version by `net.actors.alice`; aborts are ignored. */
async function touch(net: PqNetwork): Promise<StateView> {
    const before = await readNetwork(net.core);
    await submitTxn(net.actors.alice, `${before.version.toStringLong()}::network::touch`, []);
    return readNetwork(net.core);
}

/** Propose the current state with `change` applied, approve it, and touch until the network
 *  records the attempt. Returns the attempt's epoch-change session. */
export async function startAttempt(net: PqNetwork, change: Partial<EpochSpec>, description: string): Promise<AccountAddress> {
    const before = await readNetwork(net.core);
    await proposeAndApprove({ core: net.core, pool: net.workers, spec: specFrom(before, change), description });
    let session: AccountAddress | undefined;
    await waitFor('the attempt to start', async () => {
        session = (await touch(net)).epochChangeInfo?.sessionAddr;
        return session !== undefined;
    }, 30_000, 1_000);
    log(`attempt ${session!.toStringLong()} started: ${description}`);
    return session!;
}

/** Touch every 2 s, as the maintainers would in their slots, until the attempt running now has
 *  set up `epoch`; throws if it ends otherwise (FAILED, rolled back). */
export async function touchUntilEpoch(net: PqNetwork, epoch: bigint, timeoutMs: number): Promise<StateView> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
        const state = await touch(net);
        if (state.epoch >= epoch) return state;
        const info = state.epochChangeInfo;
        if (info === undefined || info.failed) throw new Error(`the attempt ended in epoch ${state.epoch} without setting up epoch ${epoch}`);
        if (Date.now() > deadline) throw new Error(`Timeout waiting for epoch ${epoch} (${timeoutMs / 1000} s)`);
        await sleep(2_000);
    }
}

/** What maintainers tag an attempt's material with: the epoch change's 64 hex digits. */
export const tagOf = (ec: AccountAddress): string => ec.toStringLong().replace(/^0x/, '');

/**
 * `network-node pq-epoch-change` for worker `i` in `session`: `role` `incoming` (a node of the
 * next committee) or `source` (of the current one; `register` if it is not in the next).
 * `oldEc`: the epoch change the attempt reshares from (`--old-tag`).
 */
export function spawnEpochChange(net: PqNetwork, i: number, session: AccountAddress, role: 'incoming' | 'source', opts: {
    register?: boolean;
    oldEc?: AccountAddress;
} = {}): ChildProcess {
    const node = { account: net.workers[i]!, port: workerPeerPort(i), stateStore: `file://${net.stateDirs[i]}` };
    return spawnProtocol({ core: net.core, processes: net.processes }, 'pq-epoch-change', node, session, [
        '--role', role,
        ...(opts.register ? ['--register'] : []),
        '--tag', tagOf(session),
        ...(opts.oldEc ? ['--old-tag', tagOf(opts.oldEc)] : []),
    ], `pq-epoch-change-${tagOf(session).slice(0, 8)}-${role}`);
}
