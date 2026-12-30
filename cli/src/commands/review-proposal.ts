// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * `ace proposal review` — a live view of one proposal with a [V]ote key. A contract switch shows
 * the command that vets the proposed contract (`ace contract vet <address>`); vetting it is the
 * operator's own step before pressing [V].
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';
import { input } from '@inquirer/prompts';
import type { networkView } from '@aptos-labs/ace-sdk';

import { loadConfig } from '../config.js';
import { formatError } from '../format-error.js';
import { NetworkClient } from '../network-client.js';
import { B, C, D, E, G, R, Y, profileLabeler, type AddrLabeler } from '../render/format.js';
import { renderProposal } from '../render/proposal.js';
import { resolveProfile } from '../resolve-profile.js';

type Found = { view: networkView.StateView; slot: number; proposal: networkView.ProposalView };

function countdown(view: networkView.StateView): string {
    if (view.isEpochChanging()) return `${Y}epoch change in progress — this epoch's proposals are moot${R}`;
    const remainingMs = Number(view.epochDurationMicros / 1000n) - (Date.now() - Number(view.epochStartTimeMicros / 1000n));
    if (remainingMs <= 0) return `${Y}epoch overdue — a resharing starts on the next touch()${R}`;
    const s = Math.ceil(remainingMs / 1000);
    const hms = [Math.floor(s / 3600), Math.floor((s % 3600) / 60), s % 60].map(v => String(v).padStart(2, '0')).join(':');
    return `${hms} until the epoch ends (the proposal becomes moot)`;
}

class ReviewSession {
    found: Found | undefined;
    fetchError = '';
    lastAction = '';
    voting = false;

    constructor(
        readonly client: NetworkClient,
        readonly session: AccountAddress,
        readonly me: AccountAddress,
        readonly label: AddrLabeler,
    ) {}

    async refresh(): Promise<void> {
        try {
            const view = await this.client.getStateView();
            const hit = view.activeProposals().find(a => a.proposal.votingSession.equals(this.session));
            this.found = hit ? { view, ...hit } : undefined;
            this.fetchError = hit ? '' : `${E}No active proposal with this session address.${R}`;
        } catch (e) {
            this.fetchError = `${E}Fetch error: ${formatError(e)}${R}`;
        }
    }

    /** Why this node cannot vote now ('' if it can). */
    blocker(): string {
        if (!this.found) return this.fetchError || `${D}Loading...${R}`;
        const { view, slot, proposal } = this.found;
        const idx = view.nodeIndex(this.me);
        if (proposal.votingPassed) return `${G}✓ Proposal passed${R}`;
        if (view.isEpochChanging()) return `${Y}Epoch change in progress${R}`;
        if (idx < 0) return `${D}You are not a committee member — observer only${R}`;
        if (idx === slot) return `${C}You are the proposer (your proposal is your vote)${R}`;
        if (proposal.votes[idx]) return `${G}You already voted${R}`;
        return '';
    }

    vote(): void {
        if (this.voting || !this.found || this.blocker() !== '') return;
        this.voting = true;
        this.lastAction = `${D}Submitting vote...${R}`;
        this.client.submitVote(this.found.view.version.toStringLong(), this.session)
            .then(hash => { this.lastAction = `${G}✓ Vote submitted  (txn: ${hash.slice(0, 10)}...)${R}`; return this.refresh(); })
            .catch(e => { this.lastAction = `${E}✗ Vote failed: ${formatError(e)}${R}`; })
            .finally(() => { this.voting = false; });
    }

    render(): string {
        if (!this.found) return `  ${this.fetchError || `${D}Loading...${R}`}\n\n  ${D}[Q] Quit${R}`;
        const { view, slot, proposal } = this.found;
        const role = view.nodeIndex(this.me) >= 0 ? `${G}committee member${R}` : `${D}observer${R}`;
        const blocker = this.blocker();
        return [
            `${B}  Proposal Review${R}  ${D}(epoch ${proposal.targetEpoch} → ${proposal.targetEpoch + 1})${R}`, '',
            `  You          : ${this.me.toStringLong()}  ${D}(${role})${R}`, '',
            ...renderProposal(slot, proposal, view, this.label), '',
            `  ${countdown(view)}`, '',
            ...(blocker ? [`  ${blocker}`] : []),
            ...(this.lastAction ? [`  ${this.lastAction}`] : []), '',
            blocker ? `  ${D}[Q] Quit${R}` : `  ${B}[V]${R} Vote   ${D}[Q] Quit${R}`,
        ].join('\n');
    }
}

function enterScreen(): () => void {
    process.stdout.write('\x1b[?1049h\x1b[?25l');
    if (process.stdin.isTTY) process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding('utf8');
    const restore = () => {
        if (process.stdin.isTTY) process.stdin.setRawMode(false);
        process.stdin.pause();
        process.stdout.write('\x1b[?25h\x1b[?1049l');
    };
    process.once('SIGINT', () => { restore(); process.exit(0); });
    process.once('SIGTERM', () => { restore(); process.exit(0); });
    return restore;
}

export async function reviewProposalCommand(opts: {
    session?: string; profile?: string; account?: string;
}): Promise<void> {
    const raw = opts.session ?? (await input({ message: 'Voting session address' })).trim();
    let session: AccountAddress;
    try { session = AccountAddress.fromString(raw); } catch { throw new Error(`Invalid session address: ${raw}`); }
    const { node } = resolveProfile(opts.profile, opts.account);
    const client = NetworkClient.fromNode(node);
    const label = profileLabeler(loadConfig().nodes, node.rpcUrl, client.coreAddr);
    const review = new ReviewSession(client, session, AccountAddress.fromString(node.accountAddr), label);

    const restore = enterScreen();
    let running = true;
    process.stdin.on('data', (key: string) => {
        if (key === 'q' || key === 'Q' || key === '\x03') running = false;
        else if (key === 'v' || key === 'V') review.vote();
    });
    try {
        let lastFetch = 0;
        while (running) {
            if (Date.now() - lastFetch >= 3000) { await review.refresh(); lastFetch = Date.now(); }
            process.stdout.write('\x1b[H\x1b[2J\n' + review.render() + '\n');
            await new Promise(r => setTimeout(r, 250));
        }
    } finally {
        restore();
    }
}
