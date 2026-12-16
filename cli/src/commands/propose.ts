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
import { versionSwitchGate } from '../version/gate.js';
import { buildProposalFor, proposalFromFile, type ProposalDraft } from './proposal.js';

export type ProposeOptions = {
    profile?: string;
    account?: string;
    file?: string;
    nextVersion?: string;
    skipVersionVetting?: boolean;
};

/** Why this node cannot propose now, if it cannot. */
function cannotPropose(node: TrackedNode, view: networkView.StateView): string | undefined {
    const idx = view.nodeIndex(AccountAddress.fromString(node.accountAddr));
    if (idx < 0) return 'Only current committee members can create proposals.';
    if (view.isEpochChanging()) return 'An epoch change is running; proposals open again in the next epoch.';
    if (view.proposals[idx]) return `This node already proposed in epoch ${view.epoch} (one proposal per node per epoch).`;
    return undefined;
}

/** Nodes new to the committee must have registered an endpoint with the running version. */
async function missingEndpoints(client: NetworkClient, view: networkView.StateView, spec: networkView.EpochSpec): Promise<string[]> {
    const newcomers = spec.nodes.filter(n => view.nodeIndex(n) < 0).map(n => n.toStringLong());
    const endpoints = await Promise.all(newcomers.map(a => client.getWorkerEndpoint(view.version.toStringLong(), a)));
    return newcomers.filter((_, i) => endpoints[i] === null);
}

async function draftFor(opts: ProposeOptions, view: networkView.StateView): Promise<ProposalDraft | null> {
    if (!opts.file) {
        const next = opts.nextVersion ? AccountAddress.fromString(opts.nextVersion).toStringLong() : undefined;
        return buildProposalFor(view, next);
    }
    if (opts.nextVersion) throw new Error('--next-version fills the editor template; with a file, set `version` in the file.');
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
    console.log(`\nNode       ${node.alias ? `${node.alias}  (${node.accountAddr})` : node.accountAddr}`);
    console.log(`Core       ${client.coreAddr}`);
    console.log(`Version    ${view.version.toStringLong()}`);
    console.log(`Network    ${deriveRpcLabel(node.rpcUrl)}`);
    console.log(`ACE epoch  ${view.epoch}\n`);
    const blocked = cannotPropose(node, view);
    if (blocked) throw new Error(blocked);

    const draft = await draftFor(opts, view);
    if (!draft) return console.log('Cancelled.');
    const missing = await missingEndpoints(client, view, draft.spec);
    if (missing.length > 0) {
        throw new Error(`These nodes have no endpoint registered with version ${view.version.toStringLong()} ` +
            `(each must run \`${CLI} node new\` or register first):\n  ${missing.join('\n  ')}`);
    }
    const gate = await versionSwitchGate({
        client, view, target: draft.spec.version, skipVetting: opts.skipVersionVetting, log: l => console.log(l),
    });
    for (const line of gate.lines) console.log(line);
    if (!gate.allowed) throw new Error('Proposal not submitted.');

    console.log(`\nProposal: ${draft.description}`);
    for (const line of specChanges(draft.spec, view, plainLabeler)) console.log(line);
    await submitWithRetry(client, view, draft);
}
