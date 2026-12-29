// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Genesis of a deployment: the operator's `core::initialize(first_contract, handoff)` followed by
 * anyone's `<first_contract>::network::activate()`. The genesis handoff names the first committee
 * (each node with its endpoint) and the epoch duration; it carries no secrets and no keys.
 */

import { AccountAddress, type Account, type Aptos } from '@aptos-labs/ts-sdk';
import { networkView } from '@aptos-labs/ace-sdk';

import { MAX_GAS_AMOUNT } from './network-client.js';
import { MAX_COMMITTEE, MIN_COMMITTEE, MIN_EPOCH_DURATION_SECS } from './secret-usage.js';

export const MAX_ENDPOINT_BYTES = 256;

export type CommitteeMember = { addr: string; endpoint: string };

/** One committee line: `<account address> <endpoint>`. */
export function parseCommitteeMember(line: string, lineNo = 1): CommitteeMember {
    const parts = line.trim().split(/\s+/);
    if (parts.length !== 2) {
        throw new Error(`line ${lineNo}: expected "<account address> <endpoint>", got "${line.trim()}"`);
    }
    let addr: string;
    try {
        addr = AccountAddress.fromString(parts[0]!).toStringLong();
    } catch {
        throw new Error(`line ${lineNo}: "${parts[0]}" is not an account address`);
    }
    const endpoint = parts[1]!;
    const bytes = new TextEncoder().encode(endpoint).length;
    if (bytes > MAX_ENDPOINT_BYTES) {
        throw new Error(`line ${lineNo}: endpoint is ${bytes} bytes; at most ${MAX_ENDPOINT_BYTES}`);
    }
    if (!/^https?:\/\//.test(endpoint)) {
        throw new Error(`line ${lineNo}: endpoint "${endpoint}" must start with http:// or https://`);
    }
    return { addr, endpoint };
}

/**
 * Parse the genesis committee: one `<account address> <endpoint>` per line (blank lines and
 * `#` comments ignored); 4..20 distinct addresses.
 */
export function parseCommittee(text: string): CommitteeMember[] {
    const members: CommitteeMember[] = [];
    text.split(/\r?\n/).forEach((raw, i) => {
        const line = raw.replace(/#.*$/, '');
        if (line.trim()) members.push(parseCommitteeMember(line, i + 1));
    });
    if (members.length < MIN_COMMITTEE || members.length > MAX_COMMITTEE) {
        throw new Error(`the committee needs ${MIN_COMMITTEE}..${MAX_COMMITTEE} nodes; got ${members.length}`);
    }
    const seen = new Set<string>();
    for (const m of members) {
        if (seen.has(m.addr)) throw new Error(`node ${m.addr} is listed twice`);
        seen.add(m.addr);
    }
    return members;
}

export function parseEpochDurationSecs(raw: string): number {
    const secs = Number(raw.trim());
    if (!Number.isSafeInteger(secs) || secs < MIN_EPOCH_DURATION_SECS) {
        throw new Error(`invalid epoch duration "${raw.trim()}": must be an integer ≥ ${MIN_EPOCH_DURATION_SECS}`);
    }
    return secs;
}

/** The genesis handoff bytes for `core::initialize`. */
export function genesisHandoff(members: CommitteeMember[], epochDurationSecs: number, nowMicros: bigint): Uint8Array {
    return networkView.Handoff.genesis({
        nodes: members.map(m => AccountAddress.fromString(m.addr)),
        endpoints: members.map(m => m.endpoint),
        epochDurationSecs: BigInt(epochDurationSecs),
        startTimeMicros: nowMicros,
    }).toBytes();
}

async function submit(aptos: Aptos, signer: Account, fn: `${string}::${string}::${string}`, args: unknown[]): Promise<string> {
    const txn = await aptos.transaction.build.simple({
        sender: signer.accountAddress,
        data: { function: fn, functionArguments: args as never[] },
        options: { maxGasAmount: MAX_GAS_AMOUNT },
    });
    const resp = await aptos.signAndSubmitTransaction({ signer, transaction: txn });
    await aptos.waitForTransaction({ transactionHash: resp.hash, options: { checkSuccess: true } });
    return resp.hash;
}

/** `core::initialize(contract, handoff)` by the operator (the core account), then `network::activate()`. */
export async function runGenesis(args: {
    aptos: Aptos;
    operator: Account;
    contract: string;
    members: CommitteeMember[];
    epochDurationSecs: number;
}): Promise<{ initializeTxn: string; activateTxn: string }> {
    const core = args.operator.accountAddress.toStringLong();
    const handoff = genesisHandoff(args.members, args.epochDurationSecs, BigInt(Date.now()) * 1000n);
    const initializeTxn = await submit(args.aptos, args.operator, `${core}::core::initialize`, [args.contract, Array.from(handoff)]);
    const activateTxn = await submit(args.aptos, args.operator, `${args.contract}::network::activate`, []);
    return { initializeTxn, activateTxn };
}
