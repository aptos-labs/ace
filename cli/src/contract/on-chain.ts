// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { gunzipSync } from 'zlib';
import { AccountAddress, type Aptos } from '@aptos-labs/ts-sdk';

import type { ModuleCode } from './payload.js';
import type { RegistryPackage } from './vet.js';

/** What a contract address holds, read at one ledger version. */
export type OnChainContract = {
    authKey: string;
    /** `network::deployer()`; undefined if the address has no such view (not a contract). */
    deployer: string | undefined;
    registry: RegistryPackage[];
    modules: ModuleCode[];
    /** Package name → its manifest (`Move.toml` text). */
    manifests: Map<string, string>;
};

type RegistryJson = {
    packages?: Array<{
        name: string;
        upgrade_policy: { policy: number | string };
        manifest: string;
        modules: Array<{ name: string }>;
    }>;
};

function isNotFound(e: unknown): boolean {
    return (e as { status?: number })?.status === 404;
}

function unzipManifest(hex: string): string {
    try {
        return gunzipSync(Buffer.from(hex.replace(/^0x/, ''), 'hex')).toString('utf8');
    } catch {
        return '';
    }
}

async function fetchRegistry(aptos: Aptos, accountAddress: AccountAddress, ledgerVersion: bigint): Promise<RegistryJson> {
    try {
        return await aptos.getAccountResource<RegistryJson>({
            accountAddress, resourceType: '0x1::code::PackageRegistry', options: { ledgerVersion },
        });
    } catch (e) {
        if (isNotFound(e)) return { packages: [] };
        throw e;
    }
}

async function fetchDeployer(aptos: Aptos, contract: string, ledgerVersion: bigint): Promise<string | undefined> {
    try {
        const [deployer] = await aptos.view({
            payload: { function: `${contract}::network::deployer`, typeArguments: [], functionArguments: [] },
            options: { ledgerVersion },
        });
        return AccountAddress.fromString(String(deployer)).toStringLong();
    } catch {
        return undefined;
    }
}

export async function fetchOnChainContract(aptos: Aptos, contract: string): Promise<OnChainContract> {
    const accountAddress = AccountAddress.fromString(contract);
    const ledgerVersion = BigInt((await aptos.getLedgerInfo()).ledger_version);
    const [info, registry, modules, deployer] = await Promise.all([
        // `GET /accounts/X` has no ledger-version parameter: the key is read at the latest version,
        // which can only be later than the other reads (and a key is never restored once zeroed).
        aptos.getAccountInfo({ accountAddress }),
        fetchRegistry(aptos, accountAddress, ledgerVersion),
        aptos.getAccountModules({ accountAddress, options: { ledgerVersion } }),
        fetchDeployer(aptos, accountAddress.toStringLong(), ledgerVersion),
    ]);
    const packages = registry.packages ?? [];
    return {
        authKey: info.authentication_key,
        deployer,
        registry: packages.map(p => ({
            name: p.name,
            upgradePolicy: Number(p.upgrade_policy.policy),
            moduleNames: p.modules.map(m => m.name),
        })),
        modules: modules.map((m, i) => {
            if (!m.abi?.name) throw new Error(`module ${i} at ${contract} has no ABI name`);
            return { name: m.abi.name, bytecode: m.bytecode.replace(/^0x/, '').toLowerCase() };
        }),
        manifests: new Map(packages.map(p => [p.name, unzipManifest(p.manifest)])),
    };
}
