// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Readers of PQ session objects (`get_session_bcs` of `pq_vss`, `pq_dkr`, `pq_recon`), field
 * order as in wire-formats §5. `pkg` is the address the session's package is published at (a
 * version, or the admin account of a protocol scenario).
 */

import { AccountAddress, Deserializer } from '@aptos-labs/ts-sdk';

import { bytesOf, view, type MoveFunction } from './chain';

async function sessionBcs(pkg: AccountAddress, module: string, session: AccountAddress): Promise<Deserializer> {
    const fn = `${pkg.toStringLong()}::${module}::get_session_bcs` as MoveFunction;
    return new Deserializer(bytesOf((await view(fn, [session.toStringLong()]))[0]));
}

/** `vector<Option<HolderInfo>>` (X-Wing keys): whether each position has a key. */
function holderInfos(d: Deserializer): boolean[] {
    const withKey: boolean[] = [];
    for (let i = d.deserializeUleb128AsU32(); i > 0; i--) {
        const some = d.deserializeU8() === 1;
        if (some) {
            d.deserializeUleb128AsU32(); // pke scheme
            d.deserializeBytes(); // key
        }
        withKey.push(some);
    }
    return withKey;
}

const bools = (d: Deserializer): boolean[] => {
    const out: boolean[] = [];
    for (let i = d.deserializeUleb128AsU32(); i > 0; i--) out.push(d.deserializeBool());
    return out;
};

const skipByteVectors = (d: Deserializer): void => {
    for (let i = d.deserializeUleb128AsU32(); i > 0; i--) d.deserializeBytes();
};

export interface VssState {
    dealer: AccountAddress;
    holders: AccountAddress[];
    withKey: boolean[];
    stateCode: number;
    acks: boolean[];
    revealed: boolean[];
}

/** `pq_vss::SUCCESS`. */
export const VSS_SUCCESS = 4;

export async function readVssSession(pkg: AccountAddress, session: AccountAddress): Promise<VssState> {
    const d = await sessionBcs(pkg, 'pq_vss', session);
    const dealer = AccountAddress.deserialize(d);
    const holders = d.deserializeVector(AccountAddress);
    d.deserializeU64(); // threshold
    const withKey = holderInfos(d);
    const stateCode = d.deserializeU8();
    d.deserializeU64(); // deal_time_micros
    skipByteVectors(d); // commitments
    skipByteVectors(d); // ct_digests
    d.deserializeBytes(); // challenge_seed
    d.deserializeBytes(); // z_hash
    const acks = bools(d);
    const revealed = bools(d);
    return { dealer, holders, withKey, stateCode, acks, revealed };
}

export interface DkrState {
    currentNodes: AccountAddress[];
    newNodes: AccountAddress[];
    stateCode: number;
    /** vssSessions[j]: the dual session dealt by currentNodes[j]. */
    vssSessions: AccountAddress[];
    qRho: bigint[];
    recon: AccountAddress;
    newHolderAcks: boolean[];
}

/** `pq_dkr::STATE__DONE`. */
export const DKR_DONE = 2;

export async function readDkrSession(pkg: AccountAddress, session: AccountAddress): Promise<DkrState> {
    const d = await sessionBcs(pkg, 'pq_dkr', session);
    for (let i = 0; i < 4; i++) AccountAddress.deserialize(d); // caller, original, previous, old epoch change
    d.deserializeU64(); // expected_usage
    d.deserializeStr(); // note
    const currentNodes = d.deserializeVector(AccountAddress);
    d.deserializeU64(); // current_threshold
    const newNodes = d.deserializeVector(AccountAddress);
    d.deserializeU64(); // new_threshold
    const stateCode = d.deserializeU8();
    const vssSessions = d.deserializeVector(AccountAddress);
    const qRho: bigint[] = [];
    for (let i = d.deserializeUleb128AsU32(); i > 0; i--) qRho.push(d.deserializeU64());
    const recon = AccountAddress.deserialize(d);
    const newHolderAcks = bools(d);
    return { currentNodes, newNodes, stateCode, vssSessions, qRho, recon, newHolderAcks };
}

/** The DKR is DONE, every dealing succeeded with every holder's ACK and no reveal, and every new
 *  holder ACKed: everyone took part. */
export async function assertDkrFullyAcked(pkg: AccountAddress, session: AccountAddress): Promise<void> {
    const dkr = await readDkrSession(pkg, session);
    const fail = (why: string) => { throw new Error(`DKR ${session.toStringLong()}: ${why}`); };
    if (dkr.stateCode !== DKR_DONE) fail(`state ${dkr.stateCode}`);
    if (dkr.qRho.length !== dkr.currentNodes.length) fail(`Q_rho has ${dkr.qRho.length} of ${dkr.currentNodes.length} dealers`);
    for (const [j, s] of dkr.vssSessions.entries()) {
        const vss = await readVssSession(pkg, s);
        if (vss.stateCode !== VSS_SUCCESS) fail(`dealing ${j}: state ${vss.stateCode}`);
        if (!vss.acks.every((a) => a) || vss.revealed.some((r) => r)) fail(`dealing ${j}: ACKs ${vss.acks}, reveals ${vss.revealed}`);
    }
    if (!dkr.newHolderAcks.every((a) => a)) fail(`new holder ACKs ${dkr.newHolderAcks}`);
}

export interface ReconState {
    holders: AccountAddress[];
    sources: AccountAddress[];
    /** votes[i]: the hash holders[i] voted for, empty if none. */
    votes: Uint8Array[];
    stateCode: number;
    resultHash: Uint8Array;
}

/** `pq_recon::STATE__DONE`. */
export const RECON_DONE = 1;

export async function readReconSession(pkg: AccountAddress, session: AccountAddress): Promise<ReconState> {
    const d = await sessionBcs(pkg, 'pq_recon', session);
    AccountAddress.deserialize(d); // caller
    const holders = d.deserializeVector(AccountAddress);
    const sources = d.deserializeVector(AccountAddress);
    holderInfos(d);
    const votes: Uint8Array[] = [];
    for (let i = d.deserializeUleb128AsU32(); i > 0; i--) votes.push(d.deserializeBytes());
    const stateCode = d.deserializeU8();
    const resultHash = d.deserializeBytes();
    return { holders, sources, votes, stateCode, resultHash };
}
