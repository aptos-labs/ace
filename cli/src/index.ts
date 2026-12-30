// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { Command } from 'commander';

import { networkStatusCommand } from './commands/network-status.js';
import { CORE_AND_CONTRACT_HELP, registerContract } from './program/contract.js';
import { registerDeployment } from './program/deployment.js';
import { registerNode } from './program/node.js';
import { registerProposal } from './program/proposal.js';
import { action } from './program/run.js';

const program = new Command();
program.name('ace').description('ACE network CLI (operators and committee nodes)').version('0.1.0');

registerDeployment(program);
registerContract(program);
registerNode(program);
registerProposal(program);

program.command('image').description('Inspect available ACE worker images')
    .command('ls')
    .description('List recently pushed aptoslabs/ace-node tags on Docker Hub')
    .option('-n, --limit <count>', 'Number of newest tags to show (max 100)', '25')
    .action(action(async (opts: { limit?: string }) => {
        const { imageLsCommand } = await import('./commands/image-ls.js');
        await imageLsCommand(opts);
    }));

program
    .command('network-status')
    .description('Show the running network through the core: ACE contract, epoch, committee, secrets, epoch change, proposals')
    .option('-p, --profile <alias>', 'Node or deployment profile alias to use')
    .option('-a, --account <addr>', 'Account address (node or operator) of the profile to use')
    .option('-w, --watch', 'Continuously refresh (press Q to quit)')
    .addHelpText('after', CORE_AND_CONTRACT_HELP)
    .action(action((opts: { profile?: string; account?: string; watch?: boolean }) => networkStatusCommand(opts)));

program.parse();
