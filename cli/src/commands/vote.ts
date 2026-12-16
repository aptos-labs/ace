// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress } from '@aptos-labs/ts-sdk';
import { confirm } from '@inquirer/prompts';
import type { networkView } from '@aptos-labs/ace-sdk';

import { CLI } from '../cli-name.js';
import { loadConfig } from '../config.js';
import { formatError } from '../format-error.js';
import { NetworkClient } from '../network-client.js';
import { profileLabeler } from '../render/format.js';
import { renderProposal } from '../render/proposal.js';
import { resolveProfile } from '../resolve-profile.js';
import { versionSwitchGate } from '../version/gate.js';

export type VoteOptions = { profile?: string; account?: string; yes?: boolean; skipVersionVetting?: boolean };

function parseSession(raw: string): AccountAddress {
    try {
        return AccountAddress.fromString(raw);
    } catch {
        throw new Error(`Invalid session address: ${raw}`);
    }
}

/** The proposal this node may vote for, or why it may not. */
function findVotable(view: networkView.StateView, session: AccountAddress, voter: AccountAddress): { slot: number; proposal: networkView.ProposalView } {
    const found = view.activeProposals().find(a => a.proposal.votingSession.equals(session));
    if (!found) throw new Error(`No active proposal with session ${session.toStringLong()}. Run \`${CLI} network-status\` to see current proposals.`);
    const idx = view.nodeIndex(voter);
    if (idx < 0) throw new Error('Your account is not a current committee member.');
    if (found.proposal.votes[idx]) throw new Error('You have already voted for this proposal.');
    if (found.proposal.votingPassed) throw new Error('This proposal has already passed.');
    if (view.isEpochChanging()) throw new Error('An epoch change is running; this epoch\'s proposals can no longer pass.');
    return found;
}

export async function voteCommand(sessionAddr: string, opts: VoteOptions): Promise<void> {
    const session = parseSession(sessionAddr);
    const { node } = resolveProfile(opts.profile, opts.account);
    const client = NetworkClient.fromNode(node);
    const view = await client.getStateView();
    const { slot, proposal } = findVotable(view, session, AccountAddress.fromString(node.accountAddr));

    console.log();
    const label = profileLabeler(loadConfig().nodes, node.rpcUrl, client.coreAddr);
    for (const line of renderProposal(slot, proposal, view, label)) console.log(line);
    console.log();
    const gate = await versionSwitchGate({
        client, view, target: proposal.epochSpec.version, skipVetting: opts.skipVersionVetting, log: l => console.log(l),
    });
    for (const line of gate.lines) console.log(line);
    if (!gate.allowed) throw new Error('Vote not submitted.');

    if (!opts.yes && !(await confirm({ message: 'Submit vote?', default: true }))) return console.log('Cancelled.');
    console.log('Submitting vote...');
    try {
        const hash = await client.submitVote(view.version.toStringLong(), session);
        console.log(`✓ Vote submitted  (txn: ${hash})`);
    } catch (e) {
        throw new Error(`Vote failed: ${formatError(e)}`);
    }
}
