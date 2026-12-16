// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { Account, Ed25519PrivateKey } from '@aptos-labs/ts-sdk';
import { input, select } from '@inquirer/prompts';

import { CLI } from '../../cli-name.js';
import { formatError } from '../../format-error.js';
import {
    parseCommittee,
    parseCommitteeMember,
    parseEpochDurationSecs,
    type CommitteeMember,
} from '../../genesis.js';
import { MAX_COMMITTEE, MIN_COMMITTEE, proposalQuorum, secretThreshold } from '../../secret-usage.js';

export type NetworkName = 'mainnet' | 'testnet' | 'devnet' | 'localnet' | 'shelbynet' | 'shelby-private-beta' | 'custom';

const NETWORKS: { name: NetworkName; rpcUrl?: string; faucet?: string }[] = [
    { name: 'mainnet',  rpcUrl: 'https://api.mainnet.aptoslabs.com/v1' },
    { name: 'testnet',  rpcUrl: 'https://api.testnet.aptoslabs.com/v1' },
    { name: 'devnet',   rpcUrl: 'https://api.devnet.aptoslabs.com/v1',  faucet: 'https://faucet.devnet.aptoslabs.com' },
    { name: 'localnet', rpcUrl: 'http://localhost:8080/v1',              faucet: 'http://localhost:8081' },
    { name: 'shelbynet', rpcUrl: 'https://api.shelbynet.shelby.xyz/v1' },
    { name: 'shelby-private-beta' },
    { name: 'custom' },
];

export async function promptNetwork(): Promise<{ network: NetworkName; rpcUrl: string; faucet?: string }> {
    const choice = await select({
        message: 'Which network are you deploying to?',
        choices: NETWORKS.map(n => ({ name: n.name, value: n.name })),
    });
    const def = NETWORKS.find(n => n.name === choice)!;
    if (choice !== 'custom' && def.rpcUrl) return { network: choice, rpcUrl: def.rpcUrl, faucet: def.faucet };
    const rpcUrl = await input({
        message: `${choice === 'custom' ? 'Custom' : choice} fullnode REST API URL (e.g. https://my-aptos-node.example.com/v1):`,
        validate: v => /^https?:\/\//.test(v.trim()) || 'must start with http:// or https://',
    });
    const faucet = (await input({ message: 'Faucet URL (optional — leave blank to fund the operator manually):' })).trim();
    return { network: choice, rpcUrl: rpcUrl.trim(), faucet: faucet || undefined };
}

export async function promptOperatorKey(): Promise<Account> {
    const mode = await select({
        message: 'Operator signing key (its account holds the core contract and runs genesis — keep it safe):',
        choices: [
            { name: 'Generate a fresh Ed25519 keypair (recommended for new deployments)', value: 'generate' },
            { name: 'Import an existing private key', value: 'import' },
        ],
    });
    if (mode === 'generate') return Account.generate();
    const keyHex = await input({
        message: 'Operator private key (0x-prefixed, 64 hex chars):',
        validate: v => /^0x[0-9a-fA-F]{64}$/.test(v.trim()) || 'must be 0x followed by exactly 64 hex chars',
    });
    return Account.fromPrivateKey({ privateKey: new Ed25519PrivateKey(keyHex.trim()) });
}

export async function promptGeomiKeys(network: string): Promise<{ sharedNodeApiKey?: string; gasStationApiKey?: string }> {
    console.log('══════════════════════════════════════════════════════════════════════');
    console.log('  Optional: Geomi node infrastructure (recommended for testnet/mainnet)');
    console.log();
    console.log('  Geomi (https://geomi.dev) provides managed Aptos full nodes and gas stations');
    console.log('  for committee operators. Both are optional — operators then need their own');
    console.log('  RPC and APT.');
    console.log();
    console.log(`  1. Create a "Shared Node API Key" for ${network} (operators share one full node).`);
    console.log(`  2. Create a "Gas Station" for ${network} (operator transactions get sponsored).`);
    console.log('  3. Paste the keys below; press Enter at either prompt to skip.');
    console.log('══════════════════════════════════════════════════════════════════════');
    console.log();
    const sharedNodeApiKey = (await input({ message: 'Shared Node API Key (aptoslabs_…):' })).trim() || undefined;
    const gasStationApiKey = (await input({ message: 'Gas Station API Key (aptoslabs_…):' })).trim() || undefined;
    return { sharedNodeApiKey, gasStationApiKey };
}

export function printOperatorBlob(blob: string): void {
    console.log();
    console.log('══════════════════════════════════════════════════════════════════════');
    console.log('  Operator onboarding blob');
    console.log();
    console.log('  Share the JSON line below with each operator. Each operator runs');
    console.log(`  \`${CLI} node new\`, pastes the blob, starts their node and, at the end, shares`);
    console.log('  their account address and endpoint with you for the first committee.');
    console.log();
    console.log(`  ${blob}`);
    console.log('══════════════════════════════════════════════════════════════════════');
    console.log();
}

/** One `<address> <endpoint>` per prompt until an empty answer; 4..20 distinct nodes. */
export async function promptCommittee(): Promise<CommitteeMember[]> {
    console.log(`First committee: enter each node as "<account address> <endpoint>" (${MIN_COMMITTEE}..${MAX_COMMITTEE} nodes),`);
    console.log('then an empty line to finish.');
    for (;;) {
        const lines: string[] = [];
        for (;;) {
            const line = (await input({
                message: `Node ${lines.length + 1}:`,
                validate: v => !v.trim() || validMember(v),
            })).trim();
            if (!line) break;
            lines.push(line);
        }
        try {
            const members = parseCommittee(lines.join('\n'));
            const { t } = secretThreshold(members.length);
            console.log(`  n = ${members.length}: proposals need ${proposalQuorum(members.length)} votes; secrets need ${t} shares.`);
            return members;
        } catch (e) {
            console.log(`  ✗ ${formatError(e)} — enter the committee again.`);
        }
    }
}

function validMember(line: string): true | string {
    try {
        parseCommitteeMember(line);
        return true;
    } catch (e) {
        return (e as Error).message.replace(/^line 1: /, '');
    }
}

export async function promptEpochDuration(): Promise<number> {
    console.log('Epoch duration — how often the network rotates secret shares to the current committee.');
    console.log('  Minimum 30 s; typical 3600 (1 hour) for testnet/devnet, 86400 (24 hours) for mainnet.');
    const raw = await input({
        message: 'Epoch duration in seconds:',
        validate: v => {
            try { parseEpochDurationSecs(v); return true; } catch (e) { return (e as Error).message; }
        },
    });
    return parseEpochDurationSecs(raw);
}
