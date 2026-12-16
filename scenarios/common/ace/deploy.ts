// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Deploying ACE: the core at the operator's account, versions at resource accounts, genesis
 * (`core::initialize`) and activation (`network::activate`).
 */

import { Account, AccountAddress, createResourceAddress } from '@aptos-labs/ts-sdk';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { createAptos, ed25519PrivateKeyHex, submitOk, submitTxn } from '../chain';
import { CONTRACTS_DIR, LOCALNET_URL } from '../config';
import { log, runCommand } from '../helpers';

/** A version's packages in publish order; `network` must be last (its `init_module` takes the
 *  resource account's signer capability and zeroes the account's key). */
export const VERSION_PACKAGES = [
    'pke', 'worker_config', 'secret-usage', 'pq-vss', 'pq-dkg', 'pq-dkr', 'epoch-change', 'voting', 'network',
] as const;

/** `aptos move publish` of `contracts/<pkg>`, built into a temporary directory. */
export async function publishMovePackage(opts: {
    packageDir: string;
    signer: Account;
    namedAddresses: Record<string, AccountAddress>;
    /** Publish at this address instead of the signer's (a resource account with its key). */
    senderAccount?: AccountAddress;
}): Promise<void> {
    const named = Object.entries(opts.namedAddresses).map(([k, v]) => `${k}=${v.toStringLong()}`).join(',');
    const outputDir = fs.mkdtempSync(path.join(os.tmpdir(), `ace-publish-${path.basename(opts.packageDir)}-`));
    const args = [
        'move', 'publish',
        '--package-dir', opts.packageDir,
        '--output-dir', outputDir,
        '--named-addresses', named,
        '--private-key', `0x${ed25519PrivateKeyHex(opts.signer)}`,
        '--url', LOCALNET_URL,
        '--skip-fetch-latest-git-deps',
        '--assume-yes',
        ...(opts.senderAccount ? ['--sender-account', opts.senderAccount.toStringLong()] : []),
    ];
    try {
        await runCommand('aptos', args);
    } finally {
        fs.rmSync(outputDir, { recursive: true, force: true });
    }
}

/** Publish `contracts/core` at the operator's account; returns the core address. */
export async function publishCore(operator: Account): Promise<AccountAddress> {
    const core = operator.accountAddress;
    await publishMovePackage({ packageDir: path.join(CONTRACTS_DIR, 'core'), signer: operator, namedAddresses: { ace_core: core } });
    log(`core published at ${core.toStringLong()}`);
    return core;
}

/** APT the deployer moves to a new version account: it pays the gas of its own publishes. */
const VERSION_FUND_OCTAS = 10_00000000n;

/**
 * Deploy a version for `core`: `resource_account::create_resource_account_and_fund(seed, [],
 * amount)` by `deployer` (the resource account gets the deployer's key and the APT for its
 * publish gas), then every package of [`VERSION_PACKAGES`] at it. Checks that the version's key
 * is zero afterwards and returns its address `sha3_256(deployer ‖ seed ‖ 0xFF)`.
 */
export async function deployVersion(opts: { deployer: Account; core: AccountAddress; seed: string }): Promise<AccountAddress> {
    const seed = new TextEncoder().encode(opts.seed);
    const deployer = opts.deployer.accountAddress;
    const version = createResourceAddress(deployer, seed);
    await submitOk(opts.deployer, '0x1::resource_account::create_resource_account_and_fund', [Array.from(seed), [], VERSION_FUND_OCTAS]);
    const namedAddresses = { ace: version, ace_core: opts.core, deployer };
    for (const pkg of VERSION_PACKAGES) {
        const packageDir = path.join(CONTRACTS_DIR, pkg);
        await publishMovePackage({ packageDir, signer: opts.deployer, namedAddresses, senderAccount: version });
    }
    const info = await createAptos().getAccountInfo({ accountAddress: version });
    if (BigInt(info.authentication_key) !== 0n) {
        throw new Error(`version ${version.toStringLong()}: authentication key ${info.authentication_key} is not zero`);
    }
    log(`version deployed at ${version.toStringLong()} (deployer ${deployer.toStringLong()}, seed "${opts.seed}")`);
    return version;
}

/** `C::core::initialize(firstVersion, genesisHandoff)`, signed by the operator (C itself). */
export async function initializeCore(operator: Account, firstVersion: AccountAddress, genesisHandoff: Uint8Array): Promise<void> {
    const core = operator.accountAddress.toStringLong();
    await submitOk(operator, `${core}::core::initialize`, [firstVersion.toStringLong(), Array.from(genesisHandoff)]);
}

/** `ace::live::E_ALREADY_ACTIVE`. */
const ALREADY_ACTIVE = /E_ALREADY_ACTIVE|0x80004/;

/**
 * `X::network::activate()` by any account. Returns false if X was already active (a node may
 * have activated it first); throws on any other abort.
 */
export async function activateVersion(version: AccountAddress, signer: Account): Promise<boolean> {
    const out = await submitTxn(signer, `${version.toStringLong()}::network::activate`, []);
    if (out.success) return true;
    if (ALREADY_ACTIVE.test(out.vmStatus)) return false;
    throw new Error(`${version.toStringLong()}::network::activate aborted: ${out.vmStatus}`);
}
