// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** Reads through the core: `core::current()`, then that version's state view. */

import { AccountAddress } from '@aptos-labs/ts-sdk';

import { bytesOf, toAddr, view } from '../chain';
import { parseStateView, type NodeView, type StateView } from './state-view';

/** `C::core::current()`: the version that runs the network. */
export async function currentVersion(core: AccountAddress): Promise<AccountAddress> {
    const [v] = await view(`${core.toStringLong()}::core::current`);
    return toAddr(v);
}

/** `X::network::is_active()`. */
export async function isActive(version: AccountAddress): Promise<boolean> {
    const [v] = await view(`${version.toStringLong()}::network::is_active`);
    return v === true;
}

/** `X::network::state_view_bcs()`, parsed. Aborts (throws) unless X was activated. */
export async function readStateView(version: AccountAddress): Promise<StateView> {
    const [v] = await view(`${version.toStringLong()}::network::state_view_bcs`);
    return parseStateView(bytesOf(v));
}

/** The current version's state view. */
export async function readNetwork(core: AccountAddress): Promise<StateView> {
    return readStateView(await currentVersion(core));
}

export function nodeAddrs(state: StateView): AccountAddress[] {
    return state.nodes.map((n: NodeView) => n.addr);
}

/** `C::worker_config::get_user_endpoint` and `get_peer_endpoint` of `worker`. */
export async function registeredEndpoints(core: AccountAddress, worker: AccountAddress): Promise<{ user: unknown; peer: unknown }> {
    const [user] = await view(`${core.toStringLong()}::worker_config::get_user_endpoint`, [worker.toStringLong()]);
    const [peer] = await view(`${core.toStringLong()}::worker_config::get_peer_endpoint`, [worker.toStringLong()]);
    return { user, peer };
}

/** Long-hex strings, for comparing address lists. */
export function longHex(addrs: AccountAddress[]): string[] {
    return addrs.map((a) => a.toStringLong());
}

/** n - f votes of a committee of n, f = floor((n - 1) / 3) (`network::proposal_quorum`). */
export function proposalQuorum(n: number): number {
    return n - Math.floor((n - 1) / 3);
}
