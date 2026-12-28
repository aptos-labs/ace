// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * What a node's file state store holds: `<dir>/v1/<role>/<session hex>/<item>`
 * (docs/operators/state-store.md).
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';
import * as fs from 'fs';
import * as path from 'path';

/** A share (pilvi wire form) is 551,235 bytes. */
export const SHARE_BYTES = 551_235;

function filesUnder(dir: string): { path: string; bytes: number }[] {
    const out: { path: string; bytes: number }[] = [];
    const walk = (d: string) => {
        for (const e of fs.readdirSync(d, { withFileTypes: true })) {
            const p = path.join(d, e.name);
            if (e.isDirectory()) walk(p);
            else out.push({ path: p, bytes: fs.statSync(p).size });
        }
    };
    if (fs.existsSync(dir)) walk(dir);
    return out;
}

/** The node's state store holds a persisted output share (`v1/shares/<session>/my-result`): what
 *  a DKG or DKR leaves it. */
export function hasSecretShare(dir: string): boolean {
    return filesUnder(dir).some((f) => f.path.includes(`${path.sep}shares${path.sep}`) && f.bytes >= SHARE_BYTES);
}

/** The node's state store holds a verified VSS share (`v1/<holder role>/<session>/vss/<position>`). */
export function hasVssShare(dir: string): boolean {
    return filesUnder(dir).some((f) => f.path.includes(`${path.sep}vss${path.sep}`) && f.bytes >= SHARE_BYTES);
}

/** Where `item` of `session` under `role` is kept. */
export function storeItemPath(dir: string, role: string, session: AccountAddress, item: string): string {
    return path.join(dir, 'v1', role, session.toStringLong().replace(/^0x/, ''), item);
}

/** The bytes of `item`, if the node keeps it. */
export function readStoreItem(dir: string, role: string, session: AccountAddress, item: string): Uint8Array | undefined {
    const p = storeItemPath(dir, role, session, item);
    return fs.existsSync(p) ? fs.readFileSync(p) : undefined;
}

/** The node keeps its share of `session` (single or dual) at `position`. */
export function hasVssShareAt(dir: string, role: string, session: AccountAddress, position: number): boolean {
    return (readStoreItem(dir, role, session, `vss/${position}`)?.length ?? 0) >= SHARE_BYTES;
}

/** The node keeps the output share of the DKG or DKR `session`. */
export function hasOutputShare(dir: string, session: AccountAddress): boolean {
    return (readStoreItem(dir, 'shares', session, 'my-result')?.length ?? 0) >= SHARE_BYTES;
}
