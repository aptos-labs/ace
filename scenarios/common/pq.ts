// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Helpers for the post-quantum threshold PRF scenarios (`test-pq-*.ts`): the origin-check app
 * and epoch changes that create or reshare PQ secrets.
 */

import { Account, AccountAddress } from '@aptos-labs/ts-sdk';
import * as ACE from '@aptos-labs/ace-sdk';
import * as path from 'path';

import { CHAIN_ID, REPO_ROOT } from './config';
import { publishMovePackage } from './ace/deploy';
import { USAGE_PQ_PRF, type EpochSpec } from './ace/epoch-spec';
import { proposeAndApprove, specFrom, waitForEpoch } from './ace/governance';
import { readNetwork } from './ace/read';
import type { StateView } from './ace/state-view';
import type { PqNetwork } from './ace-network';
import { assert, log } from './helpers';

/** Publish the origin-check app; its `on_ace_vrf_request` view is the PQ PRF hook. */
export async function deployOriginContract(admin: Account): Promise<ACE.ContractID> {
    await publishMovePackage({
        packageDir: path.join(REPO_ROOT, 'scenarios', 'threshold-vrf-origin', 'contract'),
        signer: admin,
        namedAddresses: { admin: admin.accountAddress },
    });
    return ACE.ContractID.newAptos({ chainId: CHAIN_ID, moduleAddr: admin.accountAddress, moduleName: 'threshold_vrf_origin_demo' });
}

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
    return { before, after };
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
