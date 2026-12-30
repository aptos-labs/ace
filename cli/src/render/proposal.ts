// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import type { networkView } from '@aptos-labs/ace-sdk';

import { CLI } from '../cli-name.js';
import { proposalQuorum, secretLabel, secretThreshold } from '../secret-usage.js';
import { B, C, D, E, G, R, Y, fmtSecs, shortAddr, type AddrLabeler } from './format.js';

function committeeChanges(spec: networkView.EpochSpec, view: networkView.StateView, label: AddrLabeler): string[] {
    const cur = new Set(view.nodes.map(n => n.addr.toStringLong()));
    const nxt = new Set(spec.nodes.map(n => n.toStringLong()));
    const added = [...nxt].filter(a => !cur.has(a));
    const removed = [...cur].filter(a => !nxt.has(a));
    if (added.length === 0 && removed.length === 0) return [];
    const out = ['  Committee:'];
    for (const a of added) out.push(`    ${G}+ ${label(a)}${R}`);
    for (const a of removed) out.push(`    ${E}- ${label(a)}${R}`);
    const { t: curT } = secretThreshold(cur.size);
    const { t: nxtT } = secretThreshold(nxt.size);
    if (cur.size !== nxt.size) out.push(`  Size         : ${cur.size} → ${G}${nxt.size}${R} nodes (secret threshold ${curT} → ${G}${nxtT}${R})`);
    return out;
}

function secretChanges(spec: networkView.EpochSpec, view: networkView.StateView): string[] {
    const out: string[] = [];
    const retained = new Set(spec.secretsToRetain.map(k => k.toStringLong()));
    const dropped = view.secrets.filter(s => !retained.has(s.keypairId.toStringLong()));
    if (dropped.length > 0) out.push('  Drop secrets:');
    for (const s of dropped) out.push(`    ${E}- keypair ${shortAddr(s.keypairId.toStringLong())}  (${secretLabel(s)})${R}`);
    if (spec.newSecrets.length > 0) out.push('  New secrets:');
    for (const r of spec.newSecrets) out.push(`    ${G}+ fresh DKG  (${secretLabel(r)})${R}`);
    return out;
}

/** What changes if `spec` passes, as a delta against the current view (unchanged fields omitted). */
export function specChanges(spec: networkView.EpochSpec, view: networkView.StateView, label: AddrLabeler): string[] {
    const out: string[] = [];
    if (!spec.version.equals(view.version)) {
        out.push(`  ${Y}ACE contract : switch ${view.version.toStringLong()}${R}`);
        out.push(`  ${Y}               →      ${B}${spec.version.toStringLong()}${R}`);
        out.push(`  ${D}               (check it: ${CLI} contract vet ${spec.version.toStringLong()})${R}`);
    }
    out.push(...committeeChanges(spec, view, label));
    if (spec.epochDurationSecs * 1_000_000n !== view.epochDurationMicros) {
        const from = Number(view.epochDurationMicros / 1_000_000n);
        out.push(`  Epoch dur    : ${fmtSecs(from)} → ${G}${fmtSecs(Number(spec.epochDurationSecs))}${R}`);
    }
    out.push(...secretChanges(spec, view));
    if (out.length === 0) out.push(`  ${D}(no change: a resharing of the current secrets to the same committee)${R}`);
    return out;
}

function voteLines(p: networkView.ProposalView, view: networkView.StateView, label: AddrLabeler): string[] {
    const passed = p.votingPassed ? `${G}yes${R}` : 'no';
    const out = [`  Votes        : ${p.voteCount()}/${proposalQuorum(view.nodes.length)}  passed: ${passed}`];
    view.nodes.forEach((n, i) => {
        // Pad before colouring so escape bytes do not count as width.
        const visible = (p.votes[i] ? '✓ voted' : '✗ not voted').padEnd(11);
        out.push(`    ${p.votes[i] ? G : D}${visible}${R}  ${label(n.addr.toStringLong())}`);
    });
    return out;
}

/** One proposal: session, proposer (the node of its slot), description, changes, votes. */
export function renderProposal(slot: number, p: networkView.ProposalView, view: networkView.StateView, label: AddrLabeler): string[] {
    const proposer = view.nodes[slot]?.addr.toStringLong() ?? `slot ${slot}`;
    return [
        `  Session      : ${C}${p.votingSession.toStringLong()}${R}`,
        `  Proposer     : ${label(proposer)}`,
        `  Proposal     : ${p.description || `${p.epochSpec.nodes.length} nodes`}`,
        ...specChanges(p.epochSpec, view, label),
        ...voteLines(p, view, label),
    ];
}
