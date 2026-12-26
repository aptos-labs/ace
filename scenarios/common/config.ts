// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import * as path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, '../..');

/** The ACE Move packages under `contracts/`. */
export const CONTRACTS_DIR = path.join(REPO_ROOT, 'contracts');

/**
 * `network-node` binary from the repo-root Cargo workspace (`cargo build` at `REPO_ROOT`).
 * When `CARGO_TARGET_DIR` is set (some CI / agent setups), cargo writes it there instead.
 */
export const NETWORK_NODE_BINARY = path.join(
    process.env.CARGO_TARGET_DIR ?? path.join(REPO_ROOT, 'target'),
    'debug',
    'network-node',
);

export const LOCALNET_URL = 'http://localhost:8080/v1';
export const FAUCET_URL = 'http://localhost:8081';
export const CHAIN_ID = 4; // localnet

/** Node `i` serves user requests on `WORKER_BASE_PORT + i`. */
export const WORKER_BASE_PORT = 19000;
