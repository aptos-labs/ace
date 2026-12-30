// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import type { Command } from 'commander';

import { deploymentDefaultCommand, deploymentDeleteCommand, deploymentListCommand } from '../commands/deployment.js';
import { deploymentEditCommand } from '../commands/deployment-edit.js';
import { deploymentNewCommand } from '../commands/deployment-new/index.js';
import { action, aliasOrAccount } from './run.js';

const NEW_HELP = `
Steps: publish the core package at a new operator account C (C is the deployment's address),
deploy the first ACE contract X (the protocol packages, at a resource account of C, seed = the
release tag), print the operator onboarding blob, collect the first committee
("<address> <endpoint>" per node, 4..20 nodes) and the epoch duration, then run
C::core::initialize(X, genesis handoff) and X::network::activate().

Needs the aptos CLI on PATH and a clean tree at a release tag (vX.Y.Z).
ACE_DEPLOYMENT_NEW_SKIP_TAG_CHECK=1 relaxes both (local experiments only; NEXT_RELEASE gives the
release at an untagged commit). NODE_API_KEY, if set, is used by the aptos CLI for RPC calls.`;

export function registerDeployment(program: Command): void {
    const cmd = program.command('deployment').description('Create and manage ACE deployments (operator profiles)');
    cmd.command('new')
        .description('Create a new ACE deployment: core, first ACE contract and genesis; saves an operator profile')
        .addHelpText('after', NEW_HELP)
        .action(action(() => deploymentNewCommand()));
    cmd.command('ls')
        .description('List all deployment profiles')
        .action(action(() => deploymentListCommand()));
    cmd.command('delete [alias]')
        .description('Delete a deployment profile by alias or operator address (local-only; the core and ACE contracts on chain remain)')
        .option('-a, --account <addr>', 'Match deployment by operator address')
        .action(action((alias: string | undefined, opts: { account?: string }) => deploymentDeleteCommand(aliasOrAccount(alias, opts))));
    cmd.command('default [alias]')
        .description('Set the default deployment profile by alias or operator address')
        .option('-a, --account <addr>', 'Match deployment by operator address')
        .action(action((alias: string | undefined, opts: { account?: string }) => deploymentDefaultCommand(aliasOrAccount(alias, opts))));
    cmd.command('edit')
        .description('Edit a deployment profile in $EDITOR (alias, rpcUrl, network, API keys)')
        .option('-p, --profile <alias>', 'Deployment profile alias to use')
        .option('-a, --account <addr>', 'Operator address of the profile to use')
        .action(action((opts: { profile?: string; account?: string }) => deploymentEditCommand(opts)));
}
