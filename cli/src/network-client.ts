// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import {
    Account,
    AccountAddress,
    AptosConfig,
    Aptos,
    Ed25519PrivateKey,
    Network,
    PrivateKey,
    PrivateKeyVariants,
} from '@aptos-labs/ts-sdk';
import { networkView } from '@aptos-labs/ace-sdk';
import type { TrackedNode } from './config.js';
import { gasStationTransactionSubmitter } from './gas-station.js';

type MoveFn = `${string}::${string}::${string}`;

/**
 * The ts-sdk default max gas (2,000,000) exceeds the max_transaction_gas_amount some networks
 * configure (e.g. shelbynet caps it at 250,000), which the VM rejects before simulation runs.
 * ACE's entry calls fit well below this.
 */
export const MAX_GAS_AMOUNT = 200_000;

const SHELBYNET_HOSTS = new Set(['api.shelbynet.shelby.xyz', 'api.shelbynet.aptoslabs.com']);

/** The Aptos network `rpcUrl` belongs to, if the URL says; undefined for any other chain. */
export function knownNetwork(rpcUrl: string): Network | undefined {
    const url = rpcUrl.toLowerCase();
    if (url.includes('mainnet')) return Network.MAINNET;
    if (url.includes('testnet')) return Network.TESTNET;
    if (url.includes('devnet'))  return Network.DEVNET;
    if (url.includes('localhost') || url.includes('127.0.0.1')) return Network.LOCAL;
    let host = '';
    try { host = new URL(url).hostname; } catch { /* not a URL: no known host */ }
    return SHELBYNET_HOSTS.has(host) ? Network.SHELBYNET : undefined;
}

/**
 * The `network` to give `AptosConfig` for a client of `rpcUrl`: `knownNetwork`, else DEVNET.
 * Never CUSTOM, for which `AptosConfig` prints a note on every construction. With the fullnode
 * given, DEVNET acts as CUSTOM does for everything the CLI does: the chain id comes from the node
 * (only mainnet, testnet and local have one built in), and the default faucet and indexer URLs
 * it adds are never used here. The gas station does not take this answer (see `buildAptos`).
 */
export function inferNetwork(rpcUrl: string): Network {
    return knownNetwork(rpcUrl) ?? Network.DEVNET;
}

export function buildAptos(rpcUrl: string, rpcApiKey?: string, gasStationKey?: string): Aptos {
    const network = inferNetwork(rpcUrl);
    const clientConfig = rpcApiKey ? { HEADERS: { Authorization: `Bearer ${rpcApiKey}` } } : undefined;
    if (gasStationKey) {
        // The gas station builds its default URL from the network name: a chain the URL does not
        // name gets none of the known gas stations.
        const gs = gasStationTransactionSubmitter(rpcUrl, knownNetwork(rpcUrl) ?? Network.CUSTOM, gasStationKey);
        return new Aptos(new AptosConfig({
            network, fullnode: rpcUrl, clientConfig,
            pluginSettings: { TRANSACTION_SUBMITTER: gs },
        }));
    }
    return new Aptos(new AptosConfig({ network, fullnode: rpcUrl, clientConfig }));
}

export function accountFromKey(privateKeyHex: string): Account {
    const sk = new Ed25519PrivateKey(PrivateKey.formatPrivateKey(privateKeyHex, PrivateKeyVariants.Ed25519));
    return Account.fromPrivateKey({ privateKey: sk });
}

/**
 * Chain access for one deployment. `coreAddr` is the deployment's core: reads go through
 * `core::current()` to the contract (the protocol packages) that runs the network; transactions
 * go to a contract the caller names (the one its view was read from).
 */
export class NetworkClient {
    readonly coreAddr: string;
    readonly aptos: Aptos;
    private account: Account | undefined;
    private readonly hasGasStation: boolean;

    static fromNode(node: TrackedNode): NetworkClient {
        const client = new NetworkClient(node.rpcUrl, node.aceAddr, node.rpcApiKey, node.gasStationKey);
        if (node.accountSk) client.account = accountFromKey(node.accountSk);
        return client;
    }

    static fromDeployment(dep: { rpcUrl: string; aceAddr: string; sharedNodeApiKey?: string }): NetworkClient {
        return new NetworkClient(dep.rpcUrl, dep.aceAddr, dep.sharedNodeApiKey);
    }

    constructor(rpcUrl: string, coreAddr: string, rpcApiKey?: string, gasStationKey?: string) {
        this.coreAddr      = AccountAddress.fromString(coreAddr).toStringLong();
        this.aptos         = buildAptos(rpcUrl, rpcApiKey, gasStationKey);
        this.hasGasStation = !!gasStationKey;
    }

    signerAddress(): string | undefined {
        return this.account?.accountAddress.toStringLong();
    }

    async getChainId(): Promise<number> {
        const info = await this.aptos.getLedgerInfo();
        return Number((info as { chain_id: number }).chain_id);
    }

    async view(fn: string, args: unknown[] = []): Promise<unknown[]> {
        return this.aptos.view({
            payload: { function: fn as MoveFn, typeArguments: [], functionArguments: args as never[] },
        });
    }

    async isInitialized(): Promise<boolean> {
        const [initialized] = await this.view(`${this.coreAddr}::core::initialized`);
        return initialized === true;
    }

    async currentContract(): Promise<string> {
        return (await networkView.fetchCurrentVersion(this.aptos, this.coreAddr)).toStringLong();
    }

    async getStateView(): Promise<networkView.StateView> {
        return networkView.fetchStateView(this.aptos, this.coreAddr);
    }

    /** The endpoints `worker` registered in the core (`worker_config`); null if it registered none. */
    async getRegisteredEndpoints(worker: string): Promise<{ user: string; peer: string } | null> {
        const fn = (name: string) => `${this.coreAddr}::worker_config::${name}`;
        const [has] = await this.view(fn('has_endpoints'), [worker]);
        if (has !== true) return null;
        const [[user], [peer]] = await Promise.all([this.view(fn('get_user_endpoint'), [worker]), this.view(fn('get_peer_endpoint'), [worker])]);
        return { user: String(user), peer: String(peer) };
    }

    /**
     * The release of a package at contract address `contract` (default `Network`): the
     * `version = "..."` line of its manifest (gzip-compressed `Move.toml` in
     * `0x1::code::PackageRegistry`). Null on any failure.
     */
    async getContractRelease(contract: string, packageName: string = 'Network'): Promise<string | null> {
        const manifest = await this.getPackageManifest(contract, packageName);
        return manifest?.match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1] ?? null;
    }

    async getPackageManifest(contract: string, packageName: string): Promise<string | null> {
        try {
            const resource = await this.aptos.getAccountResource({
                accountAddress: AccountAddress.fromString(contract),
                resourceType: '0x1::code::PackageRegistry',
            });
            const packages = (resource as { packages?: Array<{ name: string; manifest: string }> }).packages ?? [];
            const pkg = packages.find(p => p.name === packageName);
            if (!pkg?.manifest) return null;
            const zlib = await import('zlib');
            return zlib.gunzipSync(Buffer.from(pkg.manifest.replace(/^0x/, ''), 'hex')).toString('utf8');
        } catch {
            return null;
        }
    }

    async getAccountBalance(addr: string): Promise<bigint> {
        const octas = await this.aptos.getAccountAPTAmount({ accountAddress: AccountAddress.fromString(addr) });
        return BigInt(octas);
    }


    async submitNewProposal(
        contract: string, spec: networkView.EpochSpec, description: string, targetEpoch: number,
    ): Promise<string> {
        const args = [Array.from(spec.toBytes()), description, targetEpoch];
        return this.submit(`${contract}::network::new_proposal`, args);
    }

    async submitVote(contract: string, votingSession: AccountAddress): Promise<string> {
        return this.submit(`${contract}::voting::vote`, [votingSession.toStringLong()]);
    }


    /** Sign with the node's key (gas-station sponsored if configured) and wait for success. */
    private async submit(fn: string, args: unknown[]): Promise<string> {
        const account = this.requireSigner();
        const txn = await this.aptos.transaction.build.simple({
            sender: account.accountAddress,
            data: { function: fn as MoveFn, functionArguments: args as never[] },
            options: { replayProtectionNonce: BigInt(Date.now()), maxGasAmount: MAX_GAS_AMOUNT },
            withFeePayer: this.hasGasStation,
        });
        const response = await this.aptos.signAndSubmitTransaction({ signer: account, transaction: txn });
        await this.aptos.waitForTransaction({ transactionHash: response.hash, options: { checkSuccess: true } });
        return response.hash;
    }

    private requireSigner(): Account {
        if (!this.account) throw new Error('No signer — node has no private key');
        return this.account;
    }
}
