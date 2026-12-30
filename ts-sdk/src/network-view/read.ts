// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress, AccountAddressInput, Aptos } from "@aptos-labs/ts-sdk";
import { hexToBytes } from "@noble/hashes/utils";
import { Handoff } from "./handoff";
import { StateView } from "./state-view";

/** Reads of the core and the version it names (one view call each). */

const MAX_READS = 3;

async function view(aptos: Aptos, fn: string): Promise<unknown> {
    const [value] = await aptos.view({
        payload: { function: fn as `${string}::${string}::${string}`, typeArguments: [], functionArguments: [] },
    });
    return value;
}

/** `<core>::core::current()`: the version that runs the network. Says so if the core is not initialized. */
export async function fetchCurrentVersion(aptos: Aptos, core: AccountAddressInput): Promise<AccountAddress> {
    const addr = AccountAddress.from(core).toStringLong();
    let current: unknown;
    try {
        current = await view(aptos, `${addr}::core::current`);
    } catch (e) {
        const initialized = await view(aptos, `${addr}::core::initialized`).catch(() => true);
        if (initialized !== false) throw e;
        throw new Error(`ACE: the core at ${addr} has not been initialized yet (the deployment has no genesis)`, { cause: e });
    }
    return AccountAddress.fromString(String(current));
}

/** `<version>::network::is_active()`: whether the version has been activated. */
export async function fetchIsActive(aptos: Aptos, version: AccountAddressInput): Promise<boolean> {
    return (await view(aptos, `${AccountAddress.from(version).toStringLong()}::network::is_active`)) === true;
}

/** `<version>::network::state_view_bcs()`, parsed. Says so if the version is not activated yet. */
export async function fetchVersionStateView(aptos: Aptos, version: AccountAddressInput): Promise<StateView> {
    const addr = AccountAddress.from(version).toStringLong();
    let hex: unknown;
    try {
        hex = await view(aptos, `${addr}::network::state_view_bcs`);
    } catch (e) {
        const active = await fetchIsActive(aptos, addr).catch(() => true);
        if (active) throw e;
        throw new Error(`ACE: version ${addr} has not been activated yet (network::activate has not run)`, { cause: e });
    }
    return StateView.fromBytes(hexToBytes(String(hex).replace(/^0x/, "")));
}

/** `<core>::core::handoff()`, parsed: the state the current version starts from. */
export async function fetchHandoff(aptos: Aptos, core: AccountAddressInput): Promise<Handoff> {
    const hex = await view(aptos, `${AccountAddress.from(core).toStringLong()}::core::handoff`);
    return Handoff.fromBytes(hexToBytes(String(hex).replace(/^0x/, "")));
}

/**
 * `version`'s state view; while `version` awaits activation (right after a handover, or right
 * after genesis), the handoff it starts from, which carries the same committee, endpoints,
 * epoch keys, secrets and epoch change.
 */
async function fetchVersionOrHandoff(aptos: Aptos, core: AccountAddressInput, version: AccountAddress): Promise<StateView> {
    try {
        return await fetchVersionStateView(aptos, version);
    } catch (e) {
        if (await fetchIsActive(aptos, version).catch(() => true)) throw e;
        return StateView.fromHandoff(version, await fetchHandoff(aptos, core));
    }
}

/**
 * The network's state: `<core>::core::current()` → X, then `X::network::state_view_bcs()` (or
 * the core's handoff while X awaits activation). If X handed over between the two reads (the
 * view names a successor), the core is read again.
 */
export async function fetchStateView(aptos: Aptos, core: AccountAddressInput): Promise<StateView> {
    for (let i = 0; i < MAX_READS; i++) {
        const version = await fetchCurrentVersion(aptos, core);
        const stateView = await fetchVersionOrHandoff(aptos, core, version);
        if (stateView.successor === undefined) return stateView;
    }
    throw new Error(`ACE: the core at ${AccountAddress.from(core).toStringLong()} kept moving to another version; try again`);
}
