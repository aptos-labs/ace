// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** Building and spawning `network-node` processes. */

import { Account, AccountAddress } from '@aptos-labs/ts-sdk';
import { spawn, type ChildProcess } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { ed25519PrivateKeyHex } from './chain';
import { LOCALNET_URL, NETWORK_NODE_BINARY, REPO_ROOT } from './config';
import { runCommand } from './helpers';

const nodeLogPaths: string[] = [];
process.on('exit', () => {
    if (nodeLogPaths.length === 0) return;
    console.log('\nNode log files:');
    for (const p of nodeLogPaths) console.log(`  ${p}`);
});

/** Build the repo-root Cargo workspace (skipped when `ACE_SKIP_CARGO_BUILD` is set, e.g. in CI). */
export async function buildRustWorkspace(): Promise<void> {
    if (process.env.ACE_SKIP_CARGO_BUILD) return;
    await runCommand('cargo', ['build'], REPO_ROOT);
}

export function spawnWithLog(args: string[], label: string): ChildProcess {
    const logPath = path.join(os.tmpdir(), `${label}.log`);
    const logFd = fs.openSync(logPath, 'w');
    nodeLogPaths.push(logPath);
    console.log(`  $ ${NETWORK_NODE_BINARY} ${args.join(' ')} (spawn)`);
    const child = spawn(NETWORK_NODE_BINARY, args, {
        env: { ...process.env, RUST_LOG: 'info' },
        stdio: ['ignore', logFd, logFd],
    });
    fs.closeSync(logFd);
    return child;
}

export interface NodeSpawnInput {
    runAs: Account;
    /** The core address (`--ace-deployment-addr`): the node follows `core::current()`. */
    core: AccountAddress;
    /** User port: user requests. */
    port: number;
    /** The public URL of `port` (`--user-endpoint`): where clients send their requests. */
    userEndpoint: string;
    /** Peer port (`--peer-port`): what the node's protocols serve the other nodes. */
    peerPort: number;
    /** The public URL of `peerPort` (`--peer-endpoint`): where the other nodes pull from. */
    peerEndpoint: string;
    /** State store URL (`file://…`) for the node's PQ shares and epoch keys. */
    stateStore: string;
    /** Split the node into a maintainer (on `peerPort`) and a handler (on `port`). */
    split?: boolean;
}

function chainArgs(opts: NodeSpawnInput): string[] {
    return [
        '--ace-deployment-api', LOCALNET_URL,
        '--ace-deployment-addr', opts.core.toStringLong(),
        '--account-addr', opts.runAs.accountAddress.toStringLong(),
        '--account-sk', `0x${ed25519PrivateKeyHex(opts.runAs)}`,
        '--state-store', opts.stateStore,
        '--user-endpoint', opts.userEndpoint,
        '--peer-endpoint', opts.peerEndpoint,
        '--peer-port', String(opts.peerPort),
    ];
}

/**
 * Spawn one node: a monolith on `port`, or (with `maintainerPort`) a maintainer that touches the
 * chain and serves its peers on `peerPort`, plus a handler on `port` that reads the same state
 * store. Returns the
 * processes spawned.
 */
export function spawnNetworkNode(opts: NodeSpawnInput): ChildProcess[] {
    const label = `ace-node-${opts.runAs.accountAddress.toStringLong()}`;
    if (!opts.split) {
        return [spawnWithLog(['run', ...chainArgs(opts), '--port', String(opts.port)], label)];
    }
    const maintainer = spawnWithLog(
        ['run', '--mode', 'maintainer', ...chainArgs(opts)],
        `${label}-maintainer`,
    );
    const handler = spawnWithLog(
        ['run', '--mode', 'handler', '--state-store', opts.stateStore, '--port', String(opts.port)],
        `${label}-handler`,
    );
    return [maintainer, handler];
}
