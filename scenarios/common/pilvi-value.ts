// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * A reconstructed value of `pq_recon` (pilvi `OpenedValue`): the headerless module-element body,
 * 54 · 256 canonical NTT-domain elements of Z_q, 319 bits each, packed least significant bit
 * first (worker-components/pilvi/src/serialize.rs; SPEC.md §4). Values add element by element,
 * so the value of a sum of sharings is the sum of their values.
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';
import { createHash } from 'crypto';

const Q_BITS = 319;
const ELEMENTS = 54 * 256;
export const VALUE_BYTES = (ELEMENTS * Q_BITS) / 8; // 551,232
/** q = 0x4b95623e69f93700 · 2^256 + 1 (pilvi `field::Q`). */
const Q = (0x4b95623e69f93700n << 256n) + 1n;
const MASK = (1n << BigInt(Q_BITS)) - 1n;

/** The elements of a value; throws unless it is well formed (length, every element < q). */
export function valueElements(body: Uint8Array): bigint[] {
    if (body.length !== VALUE_BYTES) throw new Error(`value is ${body.length} bytes, expected ${VALUE_BYTES}`);
    const out: bigint[] = [];
    for (let k = 0; k < ELEMENTS; k++) {
        const bit = k * Q_BITS;
        const bytes = Buffer.from(body.subarray(bit >> 3, Math.min(body.length, (bit >> 3) + 41)));
        const x = (BigInt(`0x${bytes.reverse().toString('hex')}`) >> BigInt(bit & 7)) & MASK;
        if (x >= Q) throw new Error(`element ${k} is not canonical`);
        out.push(x);
    }
    return out;
}

/** a + b ≡ c (mod q), element by element. */
export function isSum(a: bigint[], b: bigint[], c: bigint[]): boolean {
    return a.length === c.length && b.length === c.length && c.every((x, k) => (a[k]! + b[k]!) % Q === x);
}

/** d = SHA3-256("ACE-PQPRF-v1/DKR-X" ‖ recon session (32 bytes) ‖ value): what the holders vote
 *  for (pilvi `opening_digest`, SPEC.md §10.5). */
export function openingDigest(recon: AccountAddress, body: Uint8Array): Uint8Array {
    const h = createHash('sha3-256');
    h.update('ACE-PQPRF-v1/DKR-X');
    h.update(recon.toUint8Array());
    h.update(body);
    return h.digest();
}
