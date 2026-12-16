// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { Deserializer } from '@aptos-labs/ts-sdk';

/** A module's name and bytecode (lowercase hex, no `0x`). */
export type ModuleCode = { name: string; bytecode: string };

/** A package as rebuilt from source: what publishing it would put on chain. */
export type BuiltPackage = { name: string; upgradePolicy: number; modules: ModuleCode[] };

/** The fields of `0x1::code::PackageMetadata` the vetting uses. */
export type PackageMetadataSummary = { name: string; upgradePolicy: number; moduleNames: string[] };

function vector<T>(d: Deserializer, item: () => T): T[] {
    const len = d.deserializeUleb128AsU32();
    return Array.from({ length: len }, item);
}

/** Skip an `Option<0x1::copyable_any::Any>` (`type_name: String, data: vector<u8>`). */
function skipOptionalAny(d: Deserializer): void {
    const len = d.deserializeUleb128AsU32();
    if (len > 1) throw new Error(`PackageMetadata: option length ${len}`);
    if (len === 1) {
        d.deserializeStr();
        d.deserializeBytes();
    }
}

/**
 * Parse the BCS of `0x1::code::PackageMetadata`: name, upgrade_policy, upgrade_number,
 * source_digest, manifest, modules (name, source, source_map, extension), deps (account,
 * package_name), extension. Rejects trailing bytes.
 */
export function parsePackageMetadata(bytes: Uint8Array): PackageMetadataSummary {
    const d = new Deserializer(bytes);
    const name = d.deserializeStr();
    const upgradePolicy = d.deserializeU8();
    d.deserializeU64(); // upgrade_number
    d.deserializeStr(); // source_digest
    d.deserializeBytes(); // manifest
    const moduleNames = vector(d, () => {
        const moduleName = d.deserializeStr();
        d.deserializeBytes(); // source
        d.deserializeBytes(); // source_map
        skipOptionalAny(d);
        return moduleName;
    });
    vector(d, () => {
        d.deserializeFixedBytes(32); // account
        d.deserializeStr(); // package_name
    });
    skipOptionalAny(d);
    if (d.remaining() !== 0) throw new Error('PackageMetadata: trailing bytes');
    return { name, upgradePolicy, moduleNames };
}

function hexBody(v: unknown, what: string): string {
    if (typeof v !== 'string' || !/^0x[0-9a-fA-F]*$/.test(v)) throw new Error(`publish payload: ${what} is not 0x-hex`);
    return v.slice(2).toLowerCase();
}

/**
 * Parse the JSON `aptos move build-publish-payload` writes: a call of
 * `0x1::code::publish_package_txn(metadata_serialized, code)`. Module `i` of the metadata is
 * the bytecode `code[i]` (the aptos CLI builds both from the package's modules in one order).
 */
export function parsePublishPayload(json: unknown): BuiltPackage {
    const p = json as { function_id?: string; args?: Array<{ value?: unknown }> };
    if (p.function_id !== '0x1::code::publish_package_txn' || p.args?.length !== 2) {
        throw new Error(`publish payload: expected 0x1::code::publish_package_txn with 2 args, got ${p.function_id}`);
    }
    const metadataHex = hexBody(p.args[0]!.value, 'metadata');
    const code = p.args[1]!.value;
    if (!Array.isArray(code)) throw new Error('publish payload: code is not a list');
    const meta = parsePackageMetadata(Buffer.from(metadataHex, 'hex'));
    if (meta.moduleNames.length !== code.length) {
        throw new Error(`publish payload: ${meta.moduleNames.length} module names but ${code.length} modules`);
    }
    const modules = code.map((c, i) => ({ name: meta.moduleNames[i]!, bytecode: hexBody(c, `code[${i}]`) }));
    return { name: meta.name, upgradePolicy: meta.upgradePolicy, modules };
}
