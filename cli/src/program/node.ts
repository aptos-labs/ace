// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import type { Command } from 'commander';
import { confirm } from '@inquirer/prompts';

import { editNodeCommand } from '../commands/edit-node.js';
import { logCommand } from '../commands/log.js';
import { nodeStatusCommand } from '../commands/node-status.js';
import { profileDefaultCommand, profileDeleteCommand, profileListCommand } from '../commands/profile.js';
import { loadConfig, saveConfig } from '../config.js';
import { isNonInteractiveNodeNew, runOnboarding, type NodeNewOptions } from '../onboarding.js';
import { action, aliasOrAccount, withConsoleLogToStderr } from './run.js';

type NodeNewFlags = NodeNewOptions & { json?: boolean; setDefault?: boolean };

async function nodeNew(opts: NodeNewFlags): Promise<void> {
    const config = loadConfig();
    const nonInteractive = isNonInteractiveNodeNew(opts);
    if (opts.json && !nonInteractive) {
        throw new Error('--json requires non-interactive node new flags (for example --non-interactive --platform gcp).');
    }
    const run = () => runOnboarding(opts);
    const { nodeKey, node } = opts.json ? await withConsoleLogToStderr(run) : await run();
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
    const { alias, accountAddr, endpoint, platform, mode, image, gcp } = node;
    console.log(JSON.stringify({ nodeKey, alias, accountAddr, endpoint, platform, mode, image, gcp }, null, 2));
}

function registerNodeNew(cmd: Command): void {
    cmd.command('new')
        .description('Set up a new ACE node (profile, runtime, endpoint registration)')
        .option('--non-interactive', 'Run without prompts (currently supports GCP only)')
        .option('-y, --yes', 'Skip deploy confirmation and apply the generated Cloud Run deploy script')
        .option('--json', 'Print final machine-readable node metadata as JSON')
        .option('--set-default', 'Set the new node as the default node profile')
        .option('-d, --deployment <alias>', 'Deployment profile alias to use (defaults to default/single deployment in non-interactive mode)')
        .option('--deployment-blob <json>', 'Deployment blob JSON with rpcUrl, aceAddr, and optional rpcApiKey/gasStationKey')
        .option('--rpc-url <url>', 'Deployment RPC URL')
        .option('--ace-addr <addr>', 'The deployment\'s core address')
        .option('--rpc-api-key <key>', 'Deployment RPC API key')
        .option('--gas-station-key <key>', 'Gas station API key')
        .option('--platform <platform>', 'Deployment platform (non-interactive currently supports gcp)')
        .option('--mode <mode>', 'Mode: microservices, monolith, or metadata-management-only (default: microservices)')
        .option('--alias <alias>', 'Node profile alias')
        .option('--image <image>', 'Worker image, e.g. aptoslabs/ace-node:3.1.0')
        .option('--project <id>', 'GCP project ID')
        .option('--region <region>', 'Cloud Run region')
        .option('--service-name <name>', 'Cloud Run service name for monolith mode')
        .option('--maintainer-service-name <name>', 'Cloud Run Maintainer service name for microservices mode')
        .option('--handler-service-name <name>', 'Cloud Run Handler service name for microservices mode')
        .option('--handler-max-instances <n>', 'Cloud Run Handler max instances for microservices mode')
        .option('--endpoint <url>', 'Node endpoint to register (required if not applying deploy with --yes)')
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
        .description('Update node image, API key, gas station key, etc.')
        .option('-p, --profile <alias>', 'Profile alias to use')
        .option('-a, --account <addr>', 'Account address of the profile to use')
        .action(action((opts: { profile?: string; account?: string }) => editNodeCommand(opts)));
    cmd.command('status')
        .description('Show node profile, credentials, committee membership, deployment diff')
        .option('-p, --profile <alias>', 'Profile alias to use')
        .option('-a, --account <addr>', 'Account address of the profile to use')
        .option('-w, --watch', 'Continuously refresh (press Q to quit)')
        .option('--reveal', 'Show secret values (keys, API key) in plaintext')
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
