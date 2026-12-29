// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import type { Command } from 'commander';
import { confirm } from '@inquirer/prompts';

import { editNodeCommand } from '../commands/edit-node.js';
import { logCommand } from '../commands/log.js';
import { nodeStatusCommand } from '../commands/node-status.js';
import { profileDefaultCommand, profileDeleteCommand, profileListCommand } from '../commands/profile.js';
import { loadConfig, saveConfig } from '../config.js';
import { storeBackend } from '../node-runtime/state-store.js';
import { isNonInteractiveNodeNew, runOnboarding, type NodeNewOptions } from '../onboarding/index.js';
import { CORE_AND_CONTRACT_HELP } from './contract.js';
import { action, aliasOrAccount, withConsoleLogToStderr } from './run.js';

type NodeNewFlags = NodeNewOptions & { json?: boolean; setDefault?: boolean };

async function nodeNew(opts: NodeNewFlags): Promise<void> {
    const nonInteractive = isNonInteractiveNodeNew(opts);
    if (opts.json && !nonInteractive) {
        throw new Error('--json requires non-interactive node new flags (for example --non-interactive --platform local).');
    }
    const run = () => runOnboarding(opts);
    const { nodeKey, node } = opts.json ? await withConsoleLogToStderr(run) : await run();
    const config = loadConfig();
    config.nodes[nodeKey] = node;
    if (!config.defaultNode || opts.setDefault) {
        config.defaultNode = nodeKey;
    } else if (!nonInteractive && config.defaultNode !== nodeKey) {
        const current = config.nodes[config.defaultNode];
        const setDefault = await confirm({ message: `Set it as the default node? (current default: ${current?.alias ?? config.defaultNode})`, default: false });
        if (setDefault) config.defaultNode = nodeKey;
    }
    saveConfig(config);
    if (!opts.json) return console.log('\n✓ New node profile saved.\n');
    const { alias, accountAddr, userEndpoint, peerEndpoint, platform, mode, image, gcp, docker, local } = node;
    const stateStoreBackend = node.stateStore ? storeBackend(node.stateStore) : undefined;
    console.log(JSON.stringify({ nodeKey, alias, accountAddr, userEndpoint, peerEndpoint, stateStoreBackend, platform, mode, image, gcp, docker, local }, null, 2));
}

function registerNodeNew(cmd: Command): void {
    cmd.command('new')
        .description('Set up a new ACE node: account, state store, endpoints, runtime')
        .option('--non-interactive', 'Run without prompts (any flag below also does)')
        .option('-y, --yes', 'Apply the generated deploy script (gcp) or docker command without asking')
        .option('--json', 'Print final machine-readable node metadata as JSON')
        .option('--set-default', 'Set the new node as the default node profile')
        .option('-d, --deployment <alias>', 'Deployment profile alias to use (defaults to default/single deployment in non-interactive mode)')
        .option('--deployment-blob <json>', 'Deployment blob JSON with rpcUrl, aceAddr, and optional rpcApiKey/gasStationKey')
        .option('--rpc-url <url>', 'Deployment RPC URL')
        .option('--ace-addr <addr>', 'The deployment\'s core address')
        .option('--rpc-api-key <key>', 'Deployment RPC API key')
        .option('--gas-station-key <key>', 'Gas station API key')
        .option('--platform <platform>', 'gcp (default), docker or local')
        .option('--mode <mode>', 'microservices (gcp), monolith (docker, local), or metadata-management-only')
        .option('--alias <alias>', 'Node profile alias')
        .option('--state-store <url>', 'State store URL (file://, sqlite://, redis://, postgres://, s3://); default for docker/local: a fresh file:// directory under ~/.ace/state')
        .option('--s3-access-key-id <id>', 'Access key ID of an s3:// state store (gcp: e.g. a GCS HMAC key)')
        .option('--s3-secret-access-key <secret>', 'Its secret')
        .option('--user-endpoint <url>', 'URL clients send requests to (default: docker/local http://127.0.0.1:<port>; gcp the Handler URL)')
        .option('--peer-endpoint <url>', 'URL the other nodes pull from (default: local http://127.0.0.1:<peer port>, docker http://host.docker.internal:<peer port>; gcp the Maintainer URL)')
        .option('--port <port>', 'User port (docker, local; default: the lowest free port from 19000)')
        .option('--peer-port <port>', 'Peer port (docker, local; default: the next free port)')
        .option('--repo-path <path>', 'ACE checkout to build network-node from (local; default: this checkout)')
        .option('--container-name <name>', 'Docker container name (docker)')
        .option('--image <image>', 'Node image (docker, gcp; default: the newest published aptoslabs/ace-node X.Y.Z of this checkout\'s release major, required when there is none)')
        .option('--project <id>', 'GCP project ID')
        .option('--region <region>', 'Cloud Run region')
        .option('--maintainer-service-name <name>', 'Cloud Run Maintainer service name (the peer endpoint)')
        .option('--handler-service-name <name>', 'Cloud Run Handler service name (the user endpoint)')
        .option('--handler-max-instances <n>', 'Cloud Run Handler max instances')
        .option('--chain-rpc-json <json>', 'JSON object of chain RPC overrides, e.g. {"aptosTestnetApi":"http://10.0.0.1:8080/v1"}')
        .action(action((opts: NodeNewFlags) => nodeNew(opts)));
}

export function registerNode(program: Command): void {
    const cmd = program.command('node').description('Manage and operate ACE worker nodes');
    registerNodeNew(cmd);
    cmd.command('ls').description('List all node profiles').action(action(() => profileListCommand()));
    cmd.command('delete [alias]')
        .description('Delete a node profile by alias or account address')
        .option('-a, --account <addr>', 'Match profile by account address')
        .action(action((alias: string | undefined, opts: { account?: string }) => profileDeleteCommand(aliasOrAccount(alias, opts))));
    cmd.command('default [alias]')
        .description('Set the default node profile by alias or account address')
        .option('-a, --account <addr>', 'Match profile by account address')
        .action(action((alias: string | undefined, opts: { account?: string }) => profileDefaultCommand(aliasOrAccount(alias, opts))));
    cmd.command('edit')
        .description('Update node image, state store, endpoints, ports, keys, etc.')
        .option('-p, --profile <alias>', 'Profile alias to use')
        .option('-a, --account <addr>', 'Account address of the profile to use')
        .action(action((opts: { profile?: string; account?: string }) => editNodeCommand(opts)));
    cmd.command('status')
        .description('Show node profile, endpoints (profile and on chain), state store, committee membership, deployment diff')
        .option('-p, --profile <alias>', 'Profile alias to use')
        .option('-a, --account <addr>', 'Account address of the profile to use')
        .option('-w, --watch', 'Continuously refresh (press Q to quit)')
        .option('--reveal', 'Show secret values (keys, API key) in plaintext')
        .addHelpText('after', CORE_AND_CONTRACT_HELP)
        .action(action((opts: { profile?: string; account?: string; watch?: boolean; reveal?: boolean }) => nodeStatusCommand(opts)));
    cmd.command('log')
        .description('Stream or query node logs (docker / gcp / local)')
        .option('-p, --profile <alias>', 'Profile alias to use')
        .option('-a, --account <addr>', 'Account address of the profile to use')
        .option('--since <time>', 'Show logs after this time (e.g. -30m, -1h, 2024-01-15T10:00:00Z, 1704067200)')
        .option('--until <time>', 'Show logs before this time (same formats as --since)')
        .option('-w, --watch', 'Stream new log lines (respects --until if set)')
        .action(action((opts: { profile?: string; account?: string; since?: string; until?: string; watch?: boolean }) => logCommand(opts)));
}
