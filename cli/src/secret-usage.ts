// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { network as aceNetwork } from '@aptos-labs/ace-sdk';

/** `secret_usage::MAX_NOTE_BYTES`. */
const MAX_NOTE_BYTES = 256;

/** The primitives this contract supports (`ace::secret_usage`): the post-quantum threshold PRF. */
const PRIMITIVES = [
    {
        id: aceNetwork.PRIMITIVE_PILVI_DPRF_13824_Q318,
        usage: aceNetwork.USAGE_PILVI_DPRF_13824_Q318,
        label: 'Pilvi dPRF (post-quantum threshold PRF)',
    },
];

/** Committee size bounds (`pq_vss::committee_size_supported`). */
export const MIN_COMMITTEE = 4;
export const MAX_COMMITTEE = 20;
/** `network::MIN_EPOCH_DURATION_SECS`. */
export const MIN_EPOCH_DURATION_SECS = 30;
/** `network::MAX_DESCRIPTION_BYTES`. */
export const MAX_DESCRIPTION_BYTES = 1024;

/** f = floor((n - 1) / 3): the faulty nodes a committee of n tolerates. */
export function faultBound(n: number): number {
    return n <= 0 ? 0 : Math.floor((n - 1) / 3);
}

/** Votes a proposal needs: n - f of the current committee of n (`network::proposal_quorum`). */
export function proposalQuorum(n: number): number {
    return n - faultBound(n);
}

/** The secrets' threshold for a committee of n: t = f + 1. */
export function secretThreshold(n: number): { t: number; f: number } {
    const f = faultBound(n);
    return { t: f + 1, f };
}

export function primitiveCatalogLines(): string[] {
    return PRIMITIVES.map(p => `#   ${p.id} = ${p.label}`);
}

export function usageLabel(expectedUsage: bigint): string {
    const known = PRIMITIVES.filter(p => (expectedUsage & p.usage) !== 0n);
    const unknownBits = expectedUsage & ~PRIMITIVES.reduce((mask, p) => mask | p.usage, 0n);
    const parts = known.map(p => `${p.id}:${p.label}`);
    if (unknownBits !== 0n) parts.push(`unknown usage bits ${unknownBits}`);
    return parts.join(', ') || 'no usage';
}

/** A secret or a secret request: its usage, and its note if any. */
export function secretLabel(secret: { expectedUsage: bigint; note: string }): string {
    const note = secret.note.trim();
    return note ? `${usageLabel(secret.expectedUsage)}; note: ${note}` : usageLabel(secret.expectedUsage);
}

function parsePrimitiveId(raw: unknown, field: string): number {
    if (typeof raw !== 'number' || !Number.isInteger(raw)) throw new Error(`${field}: expected a primitive id number`);
    if (!PRIMITIVES.some(p => p.id === raw)) {
        throw new Error(`${field}: unsupported primitive ${raw} (supported: ${PRIMITIVES.map(p => p.id).join(', ')})`);
    }
    return raw;
}

function request(ids: number[], note: string, field: string): aceNetwork.SecretRequest {
    if (ids.length === 0) throw new Error(`${field}: must include at least one primitive id`);
    if (new Set(ids).size !== ids.length) throw new Error(`${field}: duplicate primitive`);
    const bytes = Buffer.byteLength(note, 'utf8');
    if (bytes > MAX_NOTE_BYTES) throw new Error(`${field}.note: exceeds ${MAX_NOTE_BYTES} UTF-8 bytes (got ${bytes})`);
    const usage = ids.reduce((mask, id) => mask | aceNetwork.usageForPrimitive(id), 0n);
    return new aceNetwork.SecretRequest(usage, note);
}

/**
 * A `new_secrets` entry: a primitive id (`4`), a list of ids (`[4]`), or
 * `{ primitive = 4, note = "..." }` / `{ primitives = [4], note = "..." }`.
 */
export function parseSecretRequestSpec(raw: unknown, field: string): aceNetwork.SecretRequest {
    if (typeof raw === 'number') return request([parsePrimitiveId(raw, field)], '', field);
    if (Array.isArray(raw)) return request(raw.map((v, i) => parsePrimitiveId(v, `${field}[${i}]`)), '', field);
    if (typeof raw !== 'object' || raw === null) {
        throw new Error(`${field}: expected a primitive id, primitive id array, or request object`);
    }
    const obj = raw as Record<string, unknown>;
    const unknown = Object.keys(obj).find(k => k !== 'primitive' && k !== 'primitives' && k !== 'note');
    if (unknown) throw new Error(`${field}: unknown field "${unknown}"`);
    if ('primitive' in obj && 'primitives' in obj) throw new Error(`${field}: use either primitive or primitives, not both`);
    const rawIds = 'primitives' in obj ? obj.primitives : obj.primitive;
    const ids = Array.isArray(rawIds)
        ? rawIds.map((v, i) => parsePrimitiveId(v, `${field}.primitives[${i}]`))
        : [parsePrimitiveId(rawIds, `${field}.primitive`)];
    const note = obj.note ?? '';
    if (typeof note !== 'string') throw new Error(`${field}.note: expected a string, got ${typeof note}`);
    return request(ids, note, field);
}
