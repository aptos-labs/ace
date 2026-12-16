// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { Network } from '@aptos-labs/ts-sdk';
import { networkView } from '@aptos-labs/ace-sdk';

import { NetworkClient, inferNetwork } from './network-client.js';

type RegisteringNode = {
    accountAddr: string;
    accountSk: string;
    rpcUrl: string;
    aceAddr: string;
    rpcApiKey?: string;
    gasStationKey?: string;
};

async function fundOnLocalnet(node: RegisteringNode): Promise<void> {
    if (inferNetwork(node.rpcUrl) !== Network.LOCAL) return;
    process.stderr.write('\nFunding account via localnet faucet...\n');
    const faucet = new URL(node.rpcUrl);
    faucet.port = '8081';
    const resp = await fetch(`${faucet.origin}/mint?amount=100000000&address=${node.accountAddr}`, { method: 'POST' });
    process.stderr.write(resp.ok ? '  ✓ Funded\n' : `  ✗ faucet returned HTTP ${resp.status}\n`);
}

/** The running version, or why there is none yet (the deployment has not started). */
async function liveVersion(client: NetworkClient): Promise<{ version?: string; reason?: string }> {
    if (!(await client.isInitialized())) return { reason: 'the deployment has not run its genesis yet' };
    const version = await client.currentVersion();
    if (!(await networkView.fetchIsActive(client.aptos, version))) {
        return { reason: `version ${version} has not been activated yet` };
    }
    return { version };
}

/**
 * Register (or update) the node's endpoint with the version that runs the network. Before the
 * deployment's genesis there is nothing to register with: the operator puts the first
 * committee's endpoints into the genesis handoff instead.
 */
export async function registerOnChain(node: RegisteringNode, endpoint: string): Promise<void> {
    const client = NetworkClient.fromNode(node);
    await fundOnLocalnet(node);
    const { version, reason } = await liveVersion(client);
    if (!version) {
        process.stderr.write(`\nSkipping endpoint registration: ${reason}.\n`);
        process.stderr.write('Share your account address and endpoint with the operator for the first committee.\n');
        return;
    }
    process.stderr.write(`\nChecking the endpoint registered with version ${version}...\n`);
    const onChain = await client.getWorkerEndpoint(version, node.accountAddr);
    if (onChain === endpoint) {
        process.stderr.write('  already registered, matches — skipping\n');
        return;
    }
    process.stderr.write(onChain === null
        ? '  not registered — submitting register_endpoint\n'
        : `  registered as ${onChain} — updating to ${endpoint}\n`);
    const hash = await client.registerEndpoint(version, endpoint);
    process.stderr.write(`  ✓ committed (txn ${hash})\n\nRegistration complete.\n`);
}
