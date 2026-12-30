// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * The checks that decide whether a contract address X may be voted in (pure; `vetting.ts` does
 * the I/O). A contract passes iff:
 *
 * - X's authentication key is zero, so no key can sign for X (`network`'s `init_module` zeroed
 *   it when it took X's signer capability);
 * - `0x1::code::PackageRegistry` at X lists exactly the contract's packages, each immutable;
 * - the modules at X are byte-for-byte the modules rebuilt from the local sources with X's
 *   named addresses, none missing and none extra.
 */

import type { BuiltPackage, ModuleCode } from './payload.js';

/** `0x1::code::UpgradePolicy { policy: 2 }`. */
export const UPGRADE_POLICY_IMMUTABLE = 2;

/** A package as `0x1::code::PackageRegistry` lists it. */
export type RegistryPackage = { name: string; upgradePolicy: number; moduleNames: string[] };

export type VettingInput = {
    authKey: string;
    registry: RegistryPackage[];
    onChainModules: ModuleCode[];
    rebuilt: BuiltPackage[];
};

export function checkAuthKey(authKey: string): string[] {
    const hex = authKey.replace(/^0x/i, '');
    if (hex.length === 64 && /^0+$/.test(hex)) return [];
    return [`authentication key is ${authKey}, not zero: a key can still sign for this address`];
}

function sameSet(a: string[], b: string[]): boolean {
    const sa = new Set(a);
    return sa.size === new Set(b).size && b.every(x => sa.has(x));
}

export function checkRegistry(registry: RegistryPackage[], rebuilt: BuiltPackage[]): string[] {
    const problems: string[] = [];
    const expected = new Map(rebuilt.map(p => [p.name, p]));
    const present = new Set(registry.map(p => p.name));
    for (const name of expected.keys()) {
        if (!present.has(name)) problems.push(`package ${name} is not published`);
    }
    for (const pkg of registry) {
        const want = expected.get(pkg.name);
        if (!want) {
            problems.push(`unexpected package ${pkg.name}`);
            continue;
        }
        if (pkg.upgradePolicy !== UPGRADE_POLICY_IMMUTABLE) {
            problems.push(`package ${pkg.name} has upgrade policy ${pkg.upgradePolicy}, not immutable (${UPGRADE_POLICY_IMMUTABLE})`);
        }
        const wantModules = want.modules.map(m => m.name);
        if (!sameSet(pkg.moduleNames, wantModules)) {
            problems.push(`package ${pkg.name} lists modules [${pkg.moduleNames.join(', ')}], expected [${wantModules.join(', ')}]`);
        }
    }
    return problems;
}

export function compareModules(onChain: ModuleCode[], rebuilt: ModuleCode[]): string[] {
    const problems: string[] = [];
    const have = new Map(onChain.map(m => [m.name, m.bytecode.toLowerCase()]));
    const want = new Map(rebuilt.map(m => [m.name, m.bytecode.toLowerCase()]));
    if (have.size !== onChain.length) problems.push('the address lists a module name twice');
    for (const [name, code] of want) {
        const got = have.get(name);
        if (got === undefined) problems.push(`module ${name} is missing`);
        else if (got !== code) problems.push(`module ${name} differs from the rebuilt bytecode`);
    }
    for (const name of have.keys()) {
        if (!want.has(name)) problems.push(`unexpected module ${name}`);
    }
    return problems;
}

/** Every reason the contract fails vetting; empty iff it passes. */
export function vet(input: VettingInput): string[] {
    if (input.rebuilt.length === 0) return ['nothing was rebuilt to compare with'];
    return [
        ...checkAuthKey(input.authKey),
        ...checkRegistry(input.registry, input.rebuilt),
        ...compareModules(input.onChainModules, input.rebuilt.flatMap(p => p.modules)),
    ];
}

