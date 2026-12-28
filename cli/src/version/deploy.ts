// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'fs';
import * as path from 'path';
import { AccountAddress, createResourceAddress, type Account, type Aptos } from '@aptos-labs/ts-sdk';

import {
    VERSION_PACKAGES,
    ed25519PrivateKeyHex,
    prepareScratch,
    publishPackage,
    removeScratch,
    versionNamedAddresses,
} from '../deploy-contracts.js';
import { MAX_GAS_AMOUNT } from '../network-client.js';
import { fetchOnChainVersion } from './on-chain.js';

type MoveFn = `${string}::${string}::${string}`;

export type DeployVersionArgs = {
    aptos: Aptos;
    rpcUrl: string;
    /** Signs every transaction; becomes the version's `deployer`. */
    deployer: Account;
    core: string;
    seed: string;
    /** Octas moved to the version account: it pays the gas of its own publishes. */
    fundOctas: bigint;
    /** `version = "..."` stamped into each `Move.toml`. */
    releaseVersion?: string;
    /** `# ace-build:` note stamped into each `Move.toml`. */
    buildNote?: string;
};

/** The version address a deployer gets for a seed: sha3_256(deployer ‖ seed ‖ 0xFF). */
export function versionAddress(deployer: AccountAddress, seed: string): string {
    return createResourceAddress(deployer, seed).toStringLong();
}

async function submit(aptos: Aptos, signer: Account, fn: string, args: unknown[]): Promise<string> {
    const txn = await aptos.transaction.build.simple({
        sender: signer.accountAddress,
        data: { function: fn as MoveFn, functionArguments: args as never[] },
        options: { maxGasAmount: MAX_GAS_AMOUNT },
    });
    const resp = await aptos.signAndSubmitTransaction({ signer, transaction: txn });
    await aptos.waitForTransaction({ transactionHash: resp.hash, options: { checkSuccess: true } });
    return resp.hash;
}

/**
 * The account's authentication key, or `undefined` if the account does not exist. The REST API
 * answers `GET /accounts/<addr>` for any address (sequence number 0, authentication key = the
 * address), so existence is read from the `0x1::account::Account` resource, which is 404 until
 * the account is created.
 */
async function authKeyOf(aptos: Aptos, addr: string): Promise<string | undefined> {
    const accountAddress = AccountAddress.fromString(addr);
    try {
        await aptos.getAccountResource({ accountAddress, resourceType: '0x1::account::Account' });
    } catch (e) {
        if ((e as { status?: number })?.status === 404) return undefined;
        throw e;
    }
    return (await aptos.getAccountInfo({ accountAddress })).authentication_key;
}

/**
 * Create the version's resource account (funded with `fundOctas`), or reuse it if a previous run
 * of the same deployer and seed created it and has not finished publishing; top up its balance.
 */
async function ensureResourceAccount(args: DeployVersionArgs, version: string): Promise<void> {
    const { aptos, deployer } = args;
    const existing = await authKeyOf(aptos, version);
    if (existing === undefined) {
        console.log(`Creating resource account ${version} (seed "${args.seed}") ...`);
        const seed = Array.from(new TextEncoder().encode(args.seed));
        await submit(aptos, deployer, '0x1::resource_account::create_resource_account_and_fund', [seed, [], args.fundOctas]);
        return;
    }
    // A resource account created without an explicit key gets the creator's authentication key.
    if (existing !== (await authKeyOf(aptos, deployer.accountAddress.toStringLong()))) {
        throw new Error(`${version} already exists and the deployer's key does not control it (finished or foreign).`);
    }
    console.log(`Resuming: ${version} exists and is still controlled by the deployer's key.`);
    const balance = BigInt(await aptos.getAccountAPTAmount({ accountAddress: AccountAddress.fromString(version) }));
    if (balance < args.fundOctas) {
        await submit(aptos, deployer, '0x1::aptos_account::transfer', [version, args.fundOctas - balance]);
    }
}

function isZeroKey(authKey: string): boolean {
    return /^(0x)?0+$/.test(authKey);
}

/** A finished deployment of the same deployer and seed: zero key and `network::deployer()` = deployer. */
async function alreadyDeployed(args: DeployVersionArgs, version: string): Promise<boolean> {
    const key = await authKeyOf(args.aptos, version);
    if (key === undefined || !isZeroKey(key)) return false;
    const onChain = await fetchOnChainVersion(args.aptos, version);
    return onChain.deployer === args.deployer.accountAddress.toStringLong();
}

function packageName(packageDir: string): string {
    const name = readFileSync(path.join(packageDir, 'Move.toml'), 'utf8').match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1];
    if (!name) throw new Error(`no package name in ${packageDir}/Move.toml`);
    return name;
}

async function publishMissing(args: DeployVersionArgs, version: string, contractsDir: string): Promise<void> {
    const published = new Set((await fetchOnChainVersion(args.aptos, version)).registry.map(p => p.name));
    const deployerAddr = args.deployer.accountAddress.toStringLong();
    const named = versionNamedAddresses({ version, core: args.core, deployer: deployerAddr });
    for (const dir of VERSION_PACKAGES) {
        const packageDir = path.join(contractsDir, dir);
        if (published.has(packageName(packageDir))) {
            console.log(`  ${dir}: already published, skipping`);
            continue;
        }
        await publishPackage({
            packageDir, privateKeyHex: ed25519PrivateKeyHex(args.deployer), rpcUrl: args.rpcUrl,
            namedAddresses: named, senderAccount: version,
        });
    }
}

/**
 * Deploy a version of the ACE packages for the core `core`: create the resource account
 * `versionAddress(deployer, seed)` and publish the version packages there in order. Returns the
 * version address once its `network::deployer()` is the deployer and its key is zero.
 */
export async function deployVersion(args: DeployVersionArgs): Promise<string> {
    const version = versionAddress(args.deployer.accountAddress, args.seed);
    if (await alreadyDeployed(args, version)) {
        console.log(`${version} is already deployed by this deployer; reusing it.`);
        return version;
    }
    await ensureResourceAccount(args, version);
    const scratch = prepareScratch({ versionStr: args.releaseVersion, buildNote: args.buildNote });
    try {
        await publishMissing(args, version, scratch.contractsDir);
    } finally {
        removeScratch(scratch);
    }
    const onChain = await fetchOnChainVersion(args.aptos, version);
    if (onChain.deployer !== args.deployer.accountAddress.toStringLong()) {
        throw new Error(`${version}: network::deployer() is ${onChain.deployer ?? 'missing'}, expected the deployer`);
    }
    if (!isZeroKey(onChain.authKey)) {
        throw new Error(`${version}: authentication key is ${onChain.authKey}, expected zero`);
    }
    return version;
}
