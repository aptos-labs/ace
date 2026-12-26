// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** Localnet access: accounts, faucet, views and entry-function transactions. */

import {
    Account,
    AccountAddress,
    Aptos,
    AptosConfig,
    Ed25519PrivateKey,
    Network,
    type EntryFunctionArgumentTypes,
    type SimpleEntryFunctionArgumentTypes,
} from '@aptos-labs/ts-sdk';
import { randomBytes } from 'crypto';

import { FAUCET_URL, LOCALNET_URL } from './config';

export type MoveFunction = `${string}::${string}::${string}`;
type EntryArg = EntryFunctionArgumentTypes | SimpleEntryFunctionArgumentTypes;

export function createAptos(): Aptos {
    return new Aptos(new AptosConfig({ network: Network.CUSTOM, fullnode: LOCALNET_URL, faucet: FAUCET_URL }));
}

/** A deterministic Ed25519 account: private key bytes `seed, seed + 1, …, seed + 31`. */
export function accountFromSeed(seed: number): Account {
    const key = new Ed25519PrivateKey(Uint8Array.from({ length: 32 }, (_, i) => (seed + i) & 0xff));
    return Account.fromPrivateKey({ privateKey: key });
}

/** Hex (no `0x`) of an Ed25519-backed account's private key. */
export function ed25519PrivateKeyHex(account: Account): string {
    if (!('privateKey' in account)) throw new Error('expected an Ed25519-backed Account');
    const pk = account.privateKey as { toUint8Array(): Uint8Array };
    return Buffer.from(pk.toUint8Array()).toString('hex');
}

/** Parse an address as the REST API returns it (leading zeros may be stripped). */
export function toAddr(value: unknown): AccountAddress {
    return AccountAddress.fromString(String(value), { maxMissingChars: 63 });
}

export async function fundAccount(address: AccountAddress): Promise<void> {
    const resp = await fetch(`${FAUCET_URL}/mint?amount=100000000000&address=${address.toStringLong()}`, { method: 'POST' });
    if (!resp.ok) throw new Error(`Faucet error: ${resp.status} ${await resp.text()}`);
    const aptos = createAptos();
    for (const hash of (await resp.json()) as string[]) await aptos.waitForTransaction({ transactionHash: hash });
}

export async function view(fn: MoveFunction, args: EntryArg[] = []): Promise<unknown[]> {
    return createAptos().view({ payload: { function: fn, typeArguments: [], functionArguments: args } });
}

/** A `vector<u8>` view result (hex string) as bytes. */
export function bytesOf(value: unknown): Uint8Array {
    return Uint8Array.from(Buffer.from(String(value).replace(/^0x/, ''), 'hex'));
}

export interface TxnOutcome {
    hash: string;
    success: boolean;
    vmStatus: string;
    /** The events the transaction emitted (module events, e.g. a session's `SessionCreated`). */
    events: { type: string; data: Record<string, unknown> }[];
}

/**
 * Submit an entry function and wait for it to commit (success or Move abort). Orderless
 * (replay-protection nonce), so it does not race the sequence numbers of a node that signs with
 * the same account. Throws on submission or RPC errors.
 */
export async function submitTxn(signer: Account, fn: MoveFunction, args: EntryArg[]): Promise<TxnOutcome> {
    const aptos = createAptos();
    const transaction = await aptos.transaction.build.simple({
        sender: signer.accountAddress,
        data: { function: fn, typeArguments: [], functionArguments: args },
        options: { replayProtectionNonce: randomBytes(8).readBigUInt64BE() },
    });
    const pending = await aptos.signAndSubmitTransaction({ signer, transaction });
    const done = await aptos.waitForTransaction({ transactionHash: pending.hash, options: { checkSuccess: false } });
    const events = (done as { events?: TxnOutcome['events'] }).events ?? [];
    return { hash: pending.hash, success: done.success, vmStatus: done.vm_status, events };
}

/** `submitTxn`, throwing unless the transaction succeeded. */
export async function submitOk(signer: Account, fn: MoveFunction, args: EntryArg[], label: string = fn): Promise<TxnOutcome> {
    const out = await submitTxn(signer, fn, args);
    if (!out.success) throw new Error(`${label}: aborted (${out.vmStatus}), txn ${out.hash}`);
    return out;
}

/** `submitTxn`, throwing unless the transaction aborted with a `vm_status` matching `expected`. */
export async function submitExpectAbort(
    signer: Account, fn: MoveFunction, args: EntryArg[], expected: RegExp, label: string = fn,
): Promise<TxnOutcome> {
    const out = await submitTxn(signer, fn, args);
    if (out.success) throw new Error(`${label}: expected an abort matching ${expected}, but it succeeded (txn ${out.hash})`);
    if (!expected.test(out.vmStatus)) throw new Error(`${label}: aborted with "${out.vmStatus}", expected ${expected}`);
    return out;
}
