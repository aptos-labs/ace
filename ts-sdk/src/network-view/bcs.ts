// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress, Deserializer, Serializer } from "@aptos-labs/ts-sdk";

/** BCS `vector<T>`: ULEB128 length, then the elements. */
export function deserializeVector<T>(d: Deserializer, item: (d: Deserializer) => T): T[] {
    const len = d.deserializeUleb128AsU32();
    const out: T[] = [];
    for (let i = 0; i < len; i++) out.push(item(d));
    return out;
}

export function serializeVector<T>(s: Serializer, items: readonly T[], item: (s: Serializer, v: T) => void): void {
    s.serializeU32AsUleb128(items.length);
    for (const v of items) item(s, v);
}

/** BCS of a Move `Option<T>`: a vector of length 0 or 1. */
export function deserializeOption<T>(d: Deserializer, item: (d: Deserializer) => T, field: string): T | undefined {
    const len = d.deserializeUleb128AsU32();
    if (len === 0) return undefined;
    if (len !== 1) throw new Error(`${field}: option length must be 0 or 1, got ${len}`);
    return item(d);
}

export function serializeOption<T>(s: Serializer, v: T | undefined, item: (s: Serializer, v: T) => void): void {
    if (v === undefined) {
        s.serializeU32AsUleb128(0);
    } else {
        s.serializeU32AsUleb128(1);
        item(s, v);
    }
}

/** An address field where `@0x0` means "none". */
export function deserializeAddressOrNone(d: Deserializer): AccountAddress | undefined {
    const a = AccountAddress.deserialize(d);
    return a.equals(AccountAddress.ZERO) ? undefined : a;
}

export function serializeAddressOrNone(s: Serializer, a: AccountAddress | undefined): void {
    (a ?? AccountAddress.ZERO).serialize(s);
}

/** ULEB128 enum variant index; only `expected` is accepted. */
export function deserializeVariant(d: Deserializer, expected: number, type: string): void {
    const variant = d.deserializeUleb128AsU32();
    if (variant !== expected) throw new Error(`${type}: unknown variant ${variant}`);
}

/** Parse `bytes` with `parse` and require that nothing is left over. */
export function parseAll<T>(bytes: Uint8Array, parse: (d: Deserializer) => T, type: string): T {
    const d = new Deserializer(bytes);
    const value = parse(d);
    if (d.remaining() !== 0) throw new Error(`${type}: trailing bytes`);
    return value;
}
