// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import type { Command } from 'commander';

import { proposeCommand, type ProposeOptions } from '../commands/propose.js';
import { reviewProposalCommand } from '../commands/review-proposal.js';
import { voteCommand, type VoteOptions } from '../commands/vote.js';
import { action } from './run.js';

const SKIP_VETTING = 'Back a version switch without vetting the new version (prints a warning)';

const NEW_HELP = `
A proposal is an epoch spec: the version that runs the network next (default: the current one),
the next committee (4..20 nodes; new nodes must have registered an endpoint), the epoch duration,
the current secrets to keep and the new secrets to create. Only current committee members propose,
one proposal per node per epoch; the proposal counts as the proposer's vote and passes with n - f
votes (f = floor((n-1)/3)). A proposal that switches to another version is vetted first
(see ace version vet).`;

export function registerProposal(program: Command): void {
    const cmd = program.command('proposal').description('Create, review and vote on epoch proposals (committee members)');
    cmd.command('new [file]')
        .description('Create a proposal (opens $EDITOR with a template; pass a .toml file to skip the editor)')
        .option('--next-version <addr>', 'Template: propose switching to this version')
        .option('--skip-version-vetting', SKIP_VETTING)
        .option('-p, --profile <alias>', 'Node profile alias to use')
        .option('-a, --account <addr>', 'Account address of the profile to use')
        .addHelpText('after', NEW_HELP)
        .action(action((file: string | undefined, opts: ProposeOptions) => proposeCommand({ ...opts, file })));
    cmd.command('review')
        .description('Review a proposal live and optionally vote for it (interactive)')
        .option('-s, --session <addr>', 'Voting session address of the proposal')
        .option('--skip-version-vetting', SKIP_VETTING)
        .option('-p, --profile <alias>', 'Node profile alias to use')
        .option('-a, --account <addr>', 'Account address of the profile to use')
        .action(action((opts: { session?: string; profile?: string; account?: string; skipVersionVetting?: boolean }) =>
            reviewProposalCommand(opts)));
    cmd.command('vote <session>')
        .description('Vote for a proposal by its voting session address')
        .option('-y, --yes', 'Skip the confirmation prompt')
        .option('--skip-version-vetting', SKIP_VETTING)
        .option('-p, --profile <alias>', 'Node profile alias to use')
        .option('-a, --account <addr>', 'Account address of the profile to use')
        .action(action((session: string, opts: VoteOptions) => voteCommand(session, opts)));
}
