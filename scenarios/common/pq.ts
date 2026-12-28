// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Helpers for the post-quantum threshold PRF scenarios (`test-pq-*.ts`): epoch changes that
 * create or reshare PQ secrets.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';

import { AccountAddress } from '@aptos-labs/ts-sdk';

import { USAGE_PQ_PRF, type EpochSpec } from './ace/epoch-spec';
import { proposeAndApprove, specFrom, waitForEpoch } from './ace/governance';
import { readNetwork } from './ace/read';
import type { StateView } from './ace/state-view';
import type { PqNetwork } from './ace-network';
import { assert, log, waitFor } from './helpers';

/** The epoch has an epoch change and every node has an X-Wing epoch key for it. */
export function assertEpochKeys(state: StateView): void {
    assert(!state.epochChange.equals(AccountAddress.ZERO), `epoch ${state.epoch} has no epoch change`);
    for (const n of state.nodes) {
        const where = `node ${n.addr.toStringLong()}, epoch change ${state.epochChange.toStringLong()}`;
        assert(n.epochKey?.scheme === 2, `${where}: no X-Wing epoch key`);
    }
}

/**
 * A current node proposes the current state with `change` applied (`specFrom`), the others
 * approve, and this waits for the next epoch in the same version.
 */
export async function runEpochChange(net: PqNetwork, change: Partial<EpochSpec>, opts: {
    description: string;
    timeoutMs: number;
}): Promise<{ before: StateView; after: StateView }> {
    const before = await readNetwork(net.core);
    await proposeAndApprove({ core: net.core, pool: net.workers, spec: specFrom(before, change), description: opts.description });
    const after = await waitForEpoch(net.core, before.epoch + 1n, opts.timeoutMs);
    const ec = after.epochChange.toStringLong();
    log(`epoch ${after.epoch}: ${after.nodes.length} nodes, ${after.secrets.length} secrets, epoch change ${ec}`);
    assertSessionMaterialTagged(net);
    return { before, after };
}

/** The tag of every session directory in every node's store, with where it is. */
function sessionTags(net: PqNetwork): Array<{ where: string; tag: string }> {
    const out: Array<{ where: string; tag: string }> = [];
    for (const [i, dir] of net.stateDirs.entries()) {
        for (const role of SESSION_ROLES) {
            const base = path.join(dir, 'v1', role);
            if (!fs.existsSync(base)) continue;
            for (const session of fs.readdirSync(base)) {
                const tagFile = path.join(base, session, 'tag');
                if (fs.existsSync(tagFile)) out.push({ where: `node ${i} ${role}/${session.slice(0, 8)}`, tag: fs.readFileSync(tagFile, 'utf8') });
            }
        }
    }
    return out;
}

/**
 * Within `timeoutMs` the maintainers erase the session material of every epoch but the current
 * one (the previous epoch's buffer window is 30 s): every tag left is the current epoch change's.
 */
export async function assertOnlyCurrentMaterialKept(net: PqNetwork, current: AccountAddress, timeoutMs: number): Promise<void> {
    const want = current.toStringLong().replace(/^0x/, '');
    await waitFor('the maintainers to erase the material of earlier epochs', async () => sessionTags(net).every((t) => t.tag === want), timeoutMs, 2_000);
    log(`only material of epoch change ${want.slice(0, 8)}… is left (${sessionTags(net).length} session directories)`);
}

/** The directory holds a file, at any depth. */
function hasFile(dir: string): boolean {
    return fs.readdirSync(dir, { withFileTypes: true }).some((e) => !e.isDirectory() || hasFile(path.join(dir, e.name)));
}

const SESSION_ROLES = ['vss-dealers', 'vss-holders', 'dvss-dealers', 'dvss-1st-holders', 'dvss-2nd-holders', 'recon-players', 'shares'];

/**
 * Every session directory (`v1/<role>/<session>/`) in every node's state store has a `tag`: a
 * protocol an epoch change started that was not given the tag would leave material that no
 * maintainer erases.
 */
export function assertSessionMaterialTagged(net: PqNetwork): void {
    const untagged: string[] = [];
    for (const dir of net.stateDirs) {
        for (const role of SESSION_ROLES) {
            const base = path.join(dir, 'v1', role);
            if (!fs.existsSync(base)) continue;
            for (const session of fs.readdirSync(base)) {
                // An erased directory stays behind empty on the file backend.
                const dirPath = path.join(base, session);
                if (hasFile(dirPath) && !fs.existsSync(path.join(dirPath, 'tag'))) untagged.push(path.join(role, session));
            }
        }
    }
    assert(untagged.length === 0, `session material without a tag: ${untagged.slice(0, 5).join(', ')} (${untagged.length})`);
}

/** Create one PQ PRF secret (usage 16) with the current committee; returns its keypair id. */
export async function runPqDkg(net: PqNetwork, timeoutMs = 240_000): Promise<AccountAddress> {
    const newSecrets = [{ expectedUsage: USAGE_PQ_PRF, note: 'PQ PRF secret' }];
    const { before, after } = await runEpochChange(net, { newSecrets }, { description: 'PQ DKG', timeoutMs });
    const known = new Set(before.secrets.map((s) => s.keypairId.toStringLong()));
    const fresh = after.secrets.filter((s) => !known.has(s.keypairId.toStringLong()));
    assert(fresh.length === 1, `expected one new secret, got ${fresh.length}`);
    assert(fresh[0]!.expectedUsage === USAGE_PQ_PRF, `new secret usage ${fresh[0]!.expectedUsage}, expected ${USAGE_PQ_PRF}`);
    assertEpochKeys(after);
    log(`PQ secret ${fresh[0]!.keypairId.toStringLong()} created by session ${fresh[0]!.session.toStringLong()}`);
    return fresh[0]!.keypairId;
}
