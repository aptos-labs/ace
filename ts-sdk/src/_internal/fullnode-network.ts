// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { Network } from "@aptos-labs/ts-sdk";

/** Fullnode hosts of networks `@aptos-labs/ts-sdk` has a `Network` for. */
const KNOWN_HOSTS: ReadonlyMap<string, Network> = new Map([
    ["api.mainnet.aptoslabs.com", Network.MAINNET],
    ["api.testnet.aptoslabs.com", Network.TESTNET],
    ["api.devnet.aptoslabs.com", Network.DEVNET],
    ["api.shelbynet.shelby.xyz", Network.SHELBYNET],
    ["api.shelbynet.aptoslabs.com", Network.SHELBYNET],
    ["localhost", Network.LOCAL],
    ["127.0.0.1", Network.LOCAL],
    ["[::1]", Network.LOCAL],
]);

/**
 * The `network` the SDK gives `AptosConfig` for a client of `fullnodeUrl`: the network the host
 * belongs to, or `Network.DEVNET` for any other host. Never `Network.CUSTOM`, for which
 * `AptosConfig` prints a note on every construction.
 *
 * The SDK's clients only call view functions on the fullnode they are given. For those calls the
 * label is only part of a process-wide cache key for function ABIs, and the module bytecode the
 * ABIs come from is cached by address and module name alone, whatever the label. What else it
 * selects the SDK never uses: a built-in chain id for building transactions (mainnet, testnet and
 * local only; none for DEVNET, which reads it from the node as CUSTOM does) and default indexer,
 * faucet, pepper and prover URLs. DEVNET is also what `AptosConfig` assumes when given no network.
 */
export function fullnodeNetwork(fullnodeUrl: string): Network {
    let host: string;
    try {
        host = new URL(fullnodeUrl).hostname.toLowerCase();
    } catch {
        return Network.DEVNET;
    }
    return KNOWN_HOSTS.get(host) ?? Network.DEVNET;
}
