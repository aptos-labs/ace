// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import type { networkView } from '@aptos-labs/ace-sdk';

import { CLI } from '../cli-name.js';
import { deriveRpcLabel } from '../config.js';
import { proposalQuorum, secretLabel, secretThreshold } from '../secret-usage.js';
import { B, D, E, G, R, Y, epochTimer, type AddrLabeler } from './format.js';
import { renderProposal } from './proposal.js';

export type NetworkContext = {
    rpcUrl: string;
    core: string;
    /** The running contract's release (its `Network` manifest `version`), if readable. */
    release: string | null;
    label: AddrLabeler;
};

function header(view: networkView.StateView, ctx: NetworkContext): string[] {
    const release = ctx.release ? `  ${D}(release ${ctx.release})${R}` : '';
    const lines = [
        `${B}ACE Network${R}  ${deriveRpcLabel(ctx.rpcUrl)}  |  ${B}Epoch ${view.epoch}${R}  ${epochTimer(view)}`,
        `Core         : ${ctx.core}`,
        `ACE contract : ${view.version.toStringLong()}${release}`,
    ];
    if (view.successor) lines.push(`${Y}Handed over to ACE contract ${view.successor.toStringLong()}${R}`);
    if (view.epochChange) lines.push(`${D}Epoch set up by epoch change ${view.epochChange.toStringLong()}${R}`);
    return [...lines, ''];
}

function committee(view: networkView.StateView, label: AddrLabeler): string[] {
    const n = view.nodes.length;
    const { t, f } = secretThreshold(n);
    const lines = [`${B}Committee${R}  (${n} nodes; tolerates f = ${f}; proposals need ${proposalQuorum(n)} votes; secrets need ${t} shares)`];
    for (const node of view.nodes) {
        const key = node.epochKey ? `${G}epoch key ✓${R}` : `${D}no epoch key${R}`;
        lines.push(`  ${label(node.addr.toStringLong())}`);
        lines.push(`    ${D}${node.endpoint ?? '(no endpoint registered for this epoch)'}${R}  ${key}`);
    }
    return [...lines, ''];
}

function secrets(view: networkView.StateView): string[] {
    if (view.secrets.length === 0) return [`${D}No secrets.${R}`, ''];
    const lines = [`${B}Secrets${R}  (${view.secrets.length})`];
    for (const s of view.secrets) {
        lines.push(`  ${s.keypairId.toStringLong()}  ${D}(${secretLabel(s)})${R}`);
        lines.push(`  ${D}    last DKG/DKR: ${s.session.toStringLong()}${R}`);
    }
    return [...lines, ''];
}

function epochChange(view: networkView.StateView, label: AddrLabeler): string[] {
    const info = view.epochChangeInfo;
    if (!info) return [];
    const cause = info.triggeringProposalIdx === undefined
        ? 'scheduled resharing (epoch expired)'
        : `proposal of ${label(view.nodes[info.triggeringProposalIdx]?.addr.toStringLong() ?? '?')}`;
    const switching = !info.nextVersion.equals(view.version);
    const lines = [
        `${B}Epoch change${R}  ${info.failed ? `${E}FAILED (rolls back on the next touch)${R}` : `${Y}running${R}`}`,
        `  Session           : ${info.sessionAddr.toStringLong()}`,
        `  Cause             : ${cause}`,
        `  Next nodes        : ${info.nxtNodes.length}`,
        `  Next ACE contract : ${info.nextVersion.toStringLong()}${switching ? `  ${Y}(contract switch)${R}` : ''}`,
    ];
    lines.push(`  ${D}Its nodes register their endpoint and epoch key with this epoch change.${R}`);
    return [...lines, ''];
}

function proposals(view: networkView.StateView, label: AddrLabeler): string[] {
    const active = view.activeProposals();
    if (active.length === 0) return [`${D}No active proposals.${R}`];
    const lines = [`${B}Active proposals${R}  (${active.length})`];
    for (const { slot, proposal } of active) {
        lines.push('', ...renderProposal(slot, proposal, view, label), '');
        lines.push(`  ${D}→ ${CLI} proposal review -s ${proposal.votingSession.toStringLong()} [--profile <alias>]${R}`);
    }
    return lines;
}

/** The running network, read through the core. */
export function renderNetworkState(view: networkView.StateView, ctx: NetworkContext): string {
    return [
        ...header(view, ctx),
        ...committee(view, ctx.label),
        ...secrets(view),
        ...epochChange(view, ctx.label),
        ...proposals(view, ctx.label),
    ].join('\n');
}
