// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress } from '@aptos-labs/ts-sdk';
import { confirm } from '@inquirer/prompts';
import type { networkView } from '@aptos-labs/ace-sdk';

import { CLI } from '../cli-name.js';
import { deriveRpcLabel, type TrackedNode } from '../config.js';
import { formatError } from '../format-error.js';
import { NetworkClient } from '../network-client.js';
import { plainLabeler } from '../render/format.js';
import { specChanges } from '../render/proposal.js';
import { resolveProfile } from '../resolve-profile.js';
import { buildProposalFor, proposalFromFile, type ProposalDraft } from './proposal.js';

export type ProposeOptions = {
    profile?: string;
    account?: string;
    file?: string;
    nextContract?: string;
};

/** Why this node cannot propose now, if it cannot. */
function cannotPropose(node: TrackedNode, view: networkView.StateView): string | undefined {
    const idx = view.nodeIndex(AccountAddress.fromString(node.accountAddr));
    if (idx < 0) return 'Only current committee members can create proposals.';
    if (view.isEpochChanging()) return 'An epoch change is running; proposals open again in the next epoch.';
    if (view.proposals[idx]) return `This node already proposed in epoch ${view.epoch} (one proposal per node per epoch).`;
    return undefined;
}

async function draftFor(opts: ProposeOptions, view: networkView.StateView): Promise<ProposalDraft | null> {
    if (!opts.file) {
        const next = opts.nextContract ? AccountAddress.fromString(opts.nextContract).toStringLong() : undefined;
        return buildProposalFor(view, next);
    }
    if (opts.nextContract) throw new Error('--next-contract fills the editor template; with a file, set `contract` in the file.');
    return proposalFromFile(opts.file, view);
}

async function submitWithRetry(client: NetworkClient, view: networkView.StateView, draft: ProposalDraft): Promise<void> {
    for (;;) {
        console.log('\nSubmitting proposal...');
        try {
            const hash = await client.submitNewProposal(view.version.toStringLong(), draft.spec, draft.description, draft.targetEpoch);
            console.log(`✓ Proposal submitted  (txn: ${hash})`);
            console.log(`\nRun \`${CLI} network-status\` to see its voting session.`);
            return;
        } catch (e) {
            console.error(`✗ Failed: ${formatError(e)}`);
            if (!(await confirm({ message: 'Retry?', default: true }))) return;
        }
    }
}

export async function proposeCommand(opts: ProposeOptions): Promise<void> {
    const { node } = resolveProfile(opts.profile, opts.account);
    const client = NetworkClient.fromNode(node);
    const view = await client.getStateView();
    console.log(`\nNode         ${node.alias ? `${node.alias}  (${node.accountAddr})` : node.accountAddr}`);
    console.log(`Core         ${client.coreAddr}`);
    console.log(`ACE contract ${view.version.toStringLong()}`);
    console.log(`Network      ${deriveRpcLabel(node.rpcUrl)}`);
    console.log(`ACE epoch    ${view.epoch}\n`);
    const blocked = cannotPropose(node, view);
    if (blocked) throw new Error(blocked);

    const draft = await draftFor(opts, view);
    if (!draft) return console.log('Cancelled.');

    console.log(`\nProposal: ${draft.description}`);
    for (const line of specChanges(draft.spec, view, plainLabeler)) console.log(line);
    await submitWithRetry(client, view, draft);
}
