// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'fs';
import { parse as parseToml } from 'smol-toml';
import { AccountAddress } from '@aptos-labs/ts-sdk';
import { networkView } from '@aptos-labs/ace-sdk';

import { buildFromEditor } from '../editor.js';
import { CLI } from '../cli-name.js';
import {
    MAX_COMMITTEE,
    MAX_DESCRIPTION_BYTES,
    MIN_COMMITTEE,
    MIN_EPOCH_DURATION_SECS,
    parseSecretRequestSpec,
    primitiveCatalogLines,
    proposalQuorum,
    secretLabel,
} from '../secret-usage.js';

/** A proposal ready for `network::new_proposal(spec, description, target_epoch)`. */
export type ProposalDraft = {
    spec: networkView.EpochSpec;
    description: string;
    targetEpoch: number;
};

const KEYS = ['description', 'contract', 'nodes', 'epoch_duration_secs', 'secrets_to_retain', 'new_secrets'];
const MAX_EPOCH_DURATION_SECS = 18446744073709551615n / 1_000_000n;

function templateHeader(view: networkView.StateView): string[] {
    const n = view.nodes.length;
    return [
        `# ACE epoch proposal, generated from epoch ${view.epoch} of ACE contract ${view.version.toStringLong()}`,
        `# Edit this file, save, and close your editor to validate and submit.`,
        `# To cancel: delete all content, or quit your editor with a non-zero exit (e.g. :cq in vim).`,
        `#`,
        `# Your proposal counts as your vote. It passes with ${proposalQuorum(n)} votes of the current ${n} nodes`,
        `# (n - f, f = floor((n-1)/3)). There are no thresholds to choose: the secrets' threshold is f + 1`,
        `# of the next committee.`,
        ``,
        `# Required. A summary shown to voters (at most ${MAX_DESCRIPTION_BYTES} bytes).`,
        `description = ""`,
        ``,
    ];
}

/** The editor template: the current spec, with `contract` set to `nextContract` if given. */
export function generateTemplate(view: networkView.StateView, nextContract?: string): string {
    const secs = view.epochDurationMicros / 1_000_000n;
    const retain = view.secrets.map(s => `    "${s.keypairId.toStringLong()}",  # ${secretLabel(s)}`);
    return [
        ...templateHeader(view),
        `# The ACE contract (the protocol packages the core points at) that runs the network from the`,
        `# next epoch on. Keep the current ACE contract to stay; another ACE contract's address switches`,
        `# to it at the end of the epoch change. Each member vets a new ACE contract`,
        `# (\`${CLI} contract vet <address>\`) before proposing or voting for it.`,
        `contract = "${nextContract ?? view.version.toStringLong()}"`,
        ``,
        `# The next committee: ${MIN_COMMITTEE} to ${MAX_COMMITTEE} distinct nodes. Each node registers its user and peer`,
        `# endpoints (core worker_config) when it starts, and its epoch key with the epoch change, so`,
        `# each must be running when the epoch change starts.`,
        `nodes = [`,
        ...view.nodes.map(n => `    "${n.addr.toStringLong()}",`),
        `]`,
        ``,
        `# In seconds, at least ${MIN_EPOCH_DURATION_SECS}. Current: ${secs}`,
        `epoch_duration_secs = ${secs}`,
        ``,
        `# Keypair ids of current secrets to keep; each is reshared to \`nodes\`. Remove one to drop it.`,
        retain.length > 0 ? `secrets_to_retain = [\n${retain.join('\n')}\n]` : `secrets_to_retain = []`,
        ``,
        `# Secrets to create, one DKG each. Supported primitive ids:`,
        ...primitiveCatalogLines(),
        `# Example: new_secrets = [4]  or  new_secrets = [{ primitive = 4, note = "my app" }]`,
        `new_secrets = []`,
        ``,
    ].join('\n');
}

function parseAddr(raw: unknown, field: string): AccountAddress {
    if (typeof raw !== 'string') throw new Error(`${field}: expected a string address, got ${typeof raw}`);
    try {
        return AccountAddress.fromString(raw);
    } catch {
        throw new Error(`${field}: invalid address "${raw}"`);
    }
}

function parseAddrList(raw: unknown, field: string): AccountAddress[] {
    if (!Array.isArray(raw)) throw new Error(`${field}: must be an array of addresses`);
    const addrs = raw.map((v, i) => parseAddr(v, `${field}[${i}]`));
    const seen = new Set<string>();
    for (const a of addrs) {
        if (seen.has(a.toStringLong())) throw new Error(`${field}: duplicate ${a.toStringLong()}`);
        seen.add(a.toStringLong());
    }
    return addrs;
}

function parseDescription(raw: unknown): string {
    if (typeof raw !== 'string' || raw.trim() === '') throw new Error('description: required and must be non-empty');
    const description = raw.trim();
    const bytes = Buffer.byteLength(description, 'utf8');
    if (bytes > MAX_DESCRIPTION_BYTES) throw new Error(`description: exceeds ${MAX_DESCRIPTION_BYTES} bytes (got ${bytes})`);
    return description;
}

function parseContract(raw: unknown, view: networkView.StateView): AccountAddress {
    if (raw === undefined) return view.version;
    const contract = parseAddr(raw, 'contract');
    if (contract.equals(AccountAddress.ZERO)) throw new Error('contract: must not be 0x0');
    return contract;
}

function parseNodes(raw: unknown): AccountAddress[] {
    const nodes = parseAddrList(raw, 'nodes');
    if (nodes.length < MIN_COMMITTEE || nodes.length > MAX_COMMITTEE) {
        throw new Error(`nodes: the committee must have ${MIN_COMMITTEE} to ${MAX_COMMITTEE} nodes (got ${nodes.length})`);
    }
    return nodes;
}

function parseDurationSecs(raw: unknown): bigint {
    const secs = typeof raw === 'bigint' ? raw : typeof raw === 'number' && Number.isInteger(raw) ? BigInt(raw) : undefined;
    if (secs === undefined) throw new Error('epoch_duration_secs: expected an integer number of seconds');
    if (secs < BigInt(MIN_EPOCH_DURATION_SECS)) throw new Error(`epoch_duration_secs: must be at least ${MIN_EPOCH_DURATION_SECS}`);
    if (secs > MAX_EPOCH_DURATION_SECS) throw new Error('epoch_duration_secs: too large');
    return secs;
}

function parseRetain(raw: unknown, view: networkView.StateView): AccountAddress[] {
    const retain = parseAddrList(raw, 'secrets_to_retain');
    for (const kid of retain) {
        if (!view.findSecret(kid)) throw new Error(`secrets_to_retain: ${kid.toStringLong()} is not the keypair id of a current secret`);
    }
    return retain;
}

function rejectUnknownKeys(doc: Record<string, unknown>): void {
    if ('threshold' in doc) throw new Error('threshold: not an input; thresholds are derived from the committee size. Remove this line.');
    if ('epoch_duration_micros' in doc) throw new Error('epoch_duration_micros: use epoch_duration_secs (seconds).');
    const unknown = Object.keys(doc).find(k => !KEYS.includes(k));
    if (unknown) throw new Error(`${unknown}: unknown field (expected ${KEYS.join(', ')})`);
}

function tomlToDraft(doc: Record<string, unknown>, view: networkView.StateView): ProposalDraft {
    rejectUnknownKeys(doc);
    const description = parseDescription(doc['description']);
    const rawNew = doc['new_secrets'] ?? [];
    if (!Array.isArray(rawNew)) throw new Error('new_secrets: must be an array of primitive ids or request objects');
    const spec = new networkView.EpochSpec(
        parseContract(doc['contract'], view),
        parseNodes(doc['nodes']),
        parseDurationSecs(doc['epoch_duration_secs']),
        parseRetain(doc['secrets_to_retain'] ?? [], view),
        rawNew.map((v, i) => parseSecretRequestSpec(v, `new_secrets[${i}]`)),
    );
    return { spec, description, targetEpoch: view.epoch };
}

/** Parse and validate proposal TOML against the current state; null if the content is empty. */
export function validateProposalToml(content: string, view: networkView.StateView): ProposalDraft | null {
    if (content.trim() === '') {
        console.log('File is empty — cancelled.');
        return null;
    }
    let doc: Record<string, unknown>;
    try {
        doc = parseToml(content) as Record<string, unknown>;
    } catch (e) {
        throw new Error(`TOML parse error: ${(e as Error).message}`);
    }
    return tomlToDraft(doc, view);
}

/** A proposal from a TOML file (no editor). */
export async function proposalFromFile(filePath: string, view: networkView.StateView): Promise<ProposalDraft | null> {
    let content: string;
    try {
        content = readFileSync(filePath, 'utf8');
    } catch (e) {
        throw new Error(`Cannot read file "${filePath}": ${(e as Error).message}`);
    }
    return validateProposalToml(content, view);
}

/** Open $EDITOR with a template from the current state; null if the user cancelled. */
export async function buildProposalFor(view: networkView.StateView, nextContract?: string): Promise<ProposalDraft | null> {
    return buildFromEditor(generateTemplate(view, nextContract), c => validateProposalToml(c, view), { fileTag: 'proposal' });
}
