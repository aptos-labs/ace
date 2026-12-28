// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** Proposals, votes and waits for epoch changes, always against the core's current version. */

import { Account, AccountAddress } from '@aptos-labs/ts-sdk';

import { submitOk } from '../chain';
import { log, waitFor } from '../helpers';
import { epochSpecBcs, type EpochSpec } from './epoch-spec';
import { currentVersion, nodeAddrs, proposalQuorum, readNetwork, readStateView } from './read';
import type { EpochChangeView, StateView } from './state-view';

/** A spec that keeps `state` as it is (same version, committee, duration and secrets, no new
 *  secret), with `change` applied. */
export function specFrom(state: StateView, change: Partial<EpochSpec> = {}): EpochSpec {
    return {
        version: state.version,
        nodes: nodeAddrs(state),
        epochDurationSecs: state.epochDurationMicros / 1_000_000n,
        secretsToRetain: state.secrets.map((s) => s.keypairId),
        newSecrets: [],
        ...change,
    };
}

export function accountOf(pool: Account[], addr: AccountAddress): Account {
    const acc = pool.find((a) => a.accountAddress.equals(addr));
    if (!acc) throw new Error(`no account for ${addr.toStringLong()}`);
    return acc;
}

/**
 * Current node `proposer` (default: the first node of the committee) submits `spec` for the
 * current epoch (`network::new_proposal`; its proposal is its vote), then other current nodes
 * from `pool` vote (`voting::vote`) until the proposal has n - f votes. Returns the state the
 * proposal was made in.
 */
export async function proposeAndApprove(opts: {
    core: AccountAddress;
    pool: Account[];
    spec: EpochSpec;
    proposer?: AccountAddress;
    description?: string;
}): Promise<StateView> {
    const before = await readNetwork(opts.core);
    const version = before.version.toStringLong();
    const proposer = accountOf(opts.pool, opts.proposer ?? before.nodes[0]!.addr);
    await submitOk(proposer, `${version}::network::new_proposal`, [
        Array.from(epochSpecBcs(opts.spec)), opts.description ?? '', before.epoch.toString(),
    ], 'network::new_proposal');

    const after = await readStateView(before.version);
    const idx = after.nodes.findIndex((n) => n.addr.equals(proposer.accountAddress));
    const proposal = after.proposals[idx];
    if (!proposal) throw new Error(`proposal of ${proposer.accountAddress.toStringLong()} not found after new_proposal`);
    const quorum = proposalQuorum(after.nodes.length);
    let votes = proposal.votes.filter((v) => v).length;
    for (const [i, node] of after.nodes.entries()) {
        if (votes >= quorum) break;
        if (proposal.votes[i]) continue;
        const voter = accountOf(opts.pool, node.addr);
        await submitOk(voter, `${version}::voting::vote`, [proposal.votingSession.toStringLong()], 'voting::vote');
        votes += 1;
    }
    log(`proposal for epoch ${before.epoch + 1n} in ${version}: ${votes}/${after.nodes.length} votes (quorum ${quorum})`);
    return before;
}

/** Throw if the state shows a FAILED epoch-change attempt (it would only be rolled back). */
function assertNotFailed(state: StateView): void {
    const info = state.epochChangeInfo;
    if (info?.failed) throw new Error(`epoch change ${info.sessionAddr.toStringLong()} in ${state.version.toStringLong()} FAILED`);
}

/** Wait until the current version is in epoch `epoch` or later; returns its state then. */
export async function waitForEpoch(core: AccountAddress, epoch: bigint, timeoutMs: number): Promise<StateView> {
    let state: StateView | undefined;
    await waitFor(`epoch ${epoch}`, async () => {
        const s = await readNetwork(core).catch(() => undefined);
        if (s) assertNotFailed(s);
        state = s;
        return s !== undefined && s.epoch >= epoch;
    }, timeoutMs, 2_000);
    return state!;
}

/**
 * Wait until the core points at `to` (an epoch change in `from` whose spec names `to` reached
 * DONE); returns `from`'s final state.
 */
export async function waitForHandover(
    core: AccountAddress, from: AccountAddress, to: AccountAddress, timeoutMs: number,
): Promise<StateView> {
    await waitFor(`core::current() == ${to.toStringLong()}`, async () => {
        if ((await currentVersion(core).catch(() => undefined))?.equals(to)) return true;
        const s = await readStateView(from).catch(() => undefined);
        if (s) assertNotFailed(s);
        return false;
    }, timeoutMs, 2_000);
    return readStateView(from);
}

/**
 * Without proposing, wait until the network starts the epoch change that ends epoch `s` when it
 * runs out (a scheduled resharing); returns it. Throws if a proposal triggered it.
 */
export async function waitForScheduledEpochChange(core: AccountAddress, s: StateView): Promise<EpochChangeView> {
    const endsInMs = Number((s.epochStartTimeMicros + s.epochDurationMicros) / 1000n) - Date.now();
    log(`epoch ${s.epoch} runs out in ${Math.round(endsInMs / 1000)} s; nobody proposes`);
    let info: EpochChangeView | undefined;
    await waitFor('the scheduled epoch change', async () => {
        const now = await readNetwork(core);
        if (now.epoch !== s.epoch) throw new Error(`epoch ${now.epoch} began before its epoch change was seen`);
        info = now.epochChangeInfo;
        return info !== undefined;
    }, Math.max(endsInMs, 0) + 180_000, 2_000);
    if (info!.triggeringProposalIdx !== undefined) throw new Error('the epoch change was triggered by a proposal');
    return info!;
}
