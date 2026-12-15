// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'fs';
import { parse as parseToml } from 'smol-toml';
import { AccountAddress } from '@aptos-labs/ts-sdk';
import { network as aceNetwork } from '@aptos-labs/ace-sdk';

import { buildFromEditor } from '../editor.js';
import type { ProposalInput } from '../network-client.js';
import {
    isPqSecret,
    isPqUsage,
    parseSecretRequestSpec,
    PQ_MAX_COMMITTEE,
    PQ_MIN_COMMITTEE,
    primitiveCatalogLines,
    secretInfoLabel,
} from '../secret-usage.js';

// ── Template generation ───────────────────────────────────────────────────────

function pad(n: bigint | number, width = 20): string {
    return String(n).padStart(width);
}

function generateTemplate(state: aceNetwork.State): string {
    const nodesLines = state.curNodes
        .map(n => `    "${n.toStringLong()}",`)
        .join('\n');

    // Stable keypair IDs survive resharing while a proposal is being reviewed.
    const secretsLines = state.secrets.length > 0
        ? state.secrets
            .map(s => `    "${s.keypairId.toStringLong()}",  # ${secretInfoLabel(s)}`)
            .join('\n')
        : '';

    return [
        `# ACE Epoch Proposal — generated from epoch ${state.epoch}`,
        `# Edit this file, save, and close your editor to validate and submit.`,
        `# To cancel: delete all content, or quit your editor with a non-zero exit (e.g. :cq in vim).`,
        ``,
        `# Required. A human-readable summary shown in the voting UI.`,
        `description = ""`,
        ``,
        `# ── Committee ─────────────────────────────────────────────────────────────`,
        `# Comment out a node to remove it from the next epoch.`,
        `# Append an address to add a new node (must have a registered PKE key).`,
        `# Constraint: threshold >= 2, 2*threshold > n, threshold <= n`,
        `# \`threshold\` applies to the BLS secrets only. Post-quantum secrets (primitive 4) take no`,
        `# threshold: t = floor((n-1)/3) + 1 is derived from n, and while any post-quantum secret is`,
        `# retained or requested the committee must have ${PQ_MIN_COMMITTEE} to ${PQ_MAX_COMMITTEE} nodes.`,
        `nodes = [`,
        nodesLines,
        `]`,
        `threshold = ${state.curThreshold}`,
        ``,
        `# ── Epoch Duration ────────────────────────────────────────────────────────`,
        `# In microseconds. Current value: ${state.epochDurationMicros}`,
        `epoch_duration_micros = ${state.epochDurationMicros}`,
        ``,
        `# ── Secrets ───────────────────────────────────────────────────────────────`,
        `# secrets_to_retain: existing secrets carried into the next epoch.`,
        `# Comment out a secret to permanently deactivate it.`,
        state.secrets.length > 0
            ? `secrets_to_retain = [\n${secretsLines}\n]`
            : `secrets_to_retain = []`,
        ``,
        `# new_secrets: generate one fresh DKG secret for each listed primitive id.`,
        `# Supported primitive ids:`,
        ...primitiveCatalogLines(),
        `# Example: \`new_secrets = [1]\` creates a BFIBE-ShortSig-AEAD secret.`,
        `# A request may list multiple same-group primitives for one shared secret:`,
        `#   new_secrets = [{ primitives = [1, 2], note = "BFIBE + VRF" }]`,
        `# Cross-group requests such as [0, 1] are rejected.`,
        `# \`new_secrets = [4]\` creates a post-quantum PRF secret (DKG run by the nodes' PQ agents;`,
        `# every node needs a registered pq_share_key, i.e. runs with --state-store). It cannot share a`,
        `# request with other primitives.`,
        `new_secrets = []`,
        ``,
        `# Optional same-address upgrade. Use sealed package digests in publication order.`,
        `# packages_to_publish = [{ uploader = "0x...", digest = "0x..." }]`,
        `# publish_before_micros = 0 # Absolute ledger timestamp`,
        `# features_to_activate = []`,
        ``,
    ].join('\n');
}

// ── TOML → ProposalInput ──────────────────────────────────────────────────────

function parseAddr(raw: unknown, field: string): AccountAddress {
    if (typeof raw !== 'string') throw new Error(`${field}: expected a string address, got ${typeof raw}`);
    try {
        return AccountAddress.fromString(raw);
    } catch {
        throw new Error(`${field}: invalid address "${raw}"`);
    }
}

function parseU64(raw: unknown, field: string): bigint {
    if (typeof raw === 'number') return BigInt(Math.trunc(raw));
    if (typeof raw === 'bigint') return raw;
    throw new Error(`${field}: expected a number, got ${typeof raw}`);
}

function tomlToProposalInput(doc: Record<string, unknown>, targetEpoch: number): ProposalInput {
    const description = doc['description'];
    if (typeof description !== 'string' || description.trim() === '')
        throw new Error('description: required and must be non-empty');
    if (description.length > 1024)
        throw new Error(`description: exceeds 1024 bytes (got ${description.length})`);

    const rawNodes = doc['nodes'];
    if (!Array.isArray(rawNodes)) throw new Error('nodes: must be an array of addresses');
    const nodes = rawNodes.map((v, i) => parseAddr(v, `nodes[${i}]`));

    const threshold = parseU64(doc['threshold'], 'threshold');
    const n = BigInt(nodes.length);
    if (threshold < 2n || 2n * threshold <= n || threshold > n)
        throw new Error(`threshold: must satisfy threshold >= 2, 2*threshold > ${n}, threshold <= ${n} (got ${threshold})`);

    const epochDurationMicros = parseU64(doc['epoch_duration_micros'], 'epoch_duration_micros');
    if (epochDurationMicros < 30_000_000n)
        throw new Error('epoch_duration_micros: must be at least 30_000_000 (30 seconds)');

    const rawRetain = doc['secrets_to_retain'];
    if (!Array.isArray(rawRetain)) throw new Error('secrets_to_retain: must be an array of addresses');
    const secretsToRetain = rawRetain.map((v, i) => parseAddr(v, `secrets_to_retain[${i}]`));

    const rawNew = doc['new_secrets'];
    if (!Array.isArray(rawNew))
        throw new Error('new_secrets: must be an array of primitive ids or SecretRequest objects');
    const newSecrets = rawNew.map((v, i) => parseSecretRequestSpec(v, `new_secrets[${i}]`));

    const rawPackages = doc['packages_to_publish'] ?? [];
    if (!Array.isArray(rawPackages)) throw new Error('packages_to_publish: expected an array');
    const upgrade = rawPackages.length === 0 ? undefined : {
        packages: rawPackages.map((raw, i) => {
            if (typeof raw !== 'object' || raw === null) throw new Error(`packages_to_publish[${i}]: expected a table`);
            const { uploader, digest } = raw as Record<string, unknown>;
            if (typeof digest !== 'string' || !/^(?:0x)?[0-9a-fA-F]{64}$/.test(digest))
                throw new Error(`packages_to_publish[${i}].digest: expected 32-byte hex`);
            return { uploader: parseAddr(uploader, `packages_to_publish[${i}].uploader`).toStringLong(), digest };
        }),
        features: (Array.isArray(doc['features_to_activate']) ? doc['features_to_activate'] : [])
            .map((value, i) => parseU64(value, `features_to_activate[${i}]`)),
        publishBefore: parseU64(doc['publish_before_micros'], 'publish_before_micros'),
    };

    return {
        nodes,
        threshold: Number(threshold),
        epochDurationMicros,
        secretsToRetain,
        newSecrets,
        description: description.trim(),
        targetEpoch,
        ...(upgrade ? { upgrade } : {}),
    };
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Build a ProposalInput from a pre-existing TOML file (skips editor).
 * Used when the user passes a file path to `proposal new`.
 */
export async function proposalFromFile(filePath: string, state: aceNetwork.State): Promise<ProposalInput | null> {
    let content: string;
    try {
        content = readFileSync(filePath, 'utf8');
    } catch (e) {
        throw new Error(`Cannot read file "${filePath}": ${(e as Error).message}`);
    }
    return parseAndValidate(content, state);
}

/**
 * Open $EDITOR with a pre-filled TOML template, then parse and return the result.
 * Returns null if the user cancelled (empty file or non-zero editor exit).
 */
export async function buildProposalFor(state: aceNetwork.State): Promise<ProposalInput | null> {
    return buildFromEditor(generateTemplate(state), c => parseAndValidate(c, state), { fileTag: 'proposal' });
}

function parseAndValidate(content: string, state: aceNetwork.State): ProposalInput | null {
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

    const proposal = tomlToProposalInput(doc, state.epoch);

    // Cross-check secrets_to_retain against on-chain active secrets.
    const activeSessions = new Set(state.secrets.flatMap(s => [
        s.keypairId.toStringLong(), s.currentSession.toStringLong(),
    ]));
    for (const addr of proposal.secretsToRetain) {
        if (!activeSessions.has(addr.toStringLong()))
            throw new Error(`secrets_to_retain: "${addr.toStringLong()}" is not an active secret`);
    }

    checkPqCommittee(proposal, state);
    return proposal;
}

/**
 * Post-quantum secrets have no threshold input: (t, f) are derived from n (t = f + 1,
 * f = floor((n-1)/3)), which needs 4 <= n <= 20. Enforced whenever the next epoch holds a PQ
 * secret, retained or new. The BLS rule on `threshold` is checked separately and still applies.
 */
export function checkPqCommittee(proposal: ProposalInput, state: aceNetwork.State): void {
    const bySession = new Map(state.secrets.flatMap(s => [
        [s.keypairId.toStringLong(), s] as const, [s.currentSession.toStringLong(), s] as const,
    ]));
    const retainsPq = proposal.secretsToRetain.some(a => {
        const s = bySession.get(a.toStringLong());
        return s !== undefined && isPqSecret(s);
    });
    const requestsPq = proposal.newSecrets.some(r => isPqUsage(r.expectedUsage));
    if (!retainsPq && !requestsPq) return;
    const n = proposal.nodes.length;
    if (n < PQ_MIN_COMMITTEE || n > PQ_MAX_COMMITTEE) {
        const why = retainsPq ? 'retains a post-quantum secret' : 'requests a post-quantum secret';
        throw new Error(
            `nodes: this proposal ${why}, so the committee must have ${PQ_MIN_COMMITTEE} to ` +
            `${PQ_MAX_COMMITTEE} nodes (got ${n})`,
        );
    }
}

/** Parse and validate proposal TOML against the current state (exported for tests). */
export function validateProposalToml(content: string, state: aceNetwork.State): ProposalInput | null {
    return parseAndValidate(content, state);
}