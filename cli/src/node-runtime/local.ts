// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** The local-build scheme: `network-node` built from a checkout and run as one process. */

import * as path from 'path';

import { monolithRunArgs, shellWord, type NodeLaunch } from './run-args.js';
import { storeBackend, storeFeature } from './state-store.js';

/** `cargo build` of `network-node`, with the cargo feature the state store's backend needs. */
export function localBuildCmd(repoPath: string, stateStore: string): string {
    const feature = storeFeature(storeBackend(stateStore));
    const manifest = shellWord(path.join(repoPath, 'Cargo.toml'));
    return `cargo build --release -p network-node --manifest-path ${manifest}${feature ? ` --features ${feature}` : ''}`;
}

export function localBinaryPath(repoPath: string): string {
    return path.join(repoPath, 'target', 'release', 'network-node');
}

/** The arguments the CLI starts the local process with. */
export function localRunArgs(l: NodeLaunch, port: string, peerPort: string): string[] {
    return monolithRunArgs(l, port, peerPort);
}
