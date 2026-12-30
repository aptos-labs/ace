// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** Parser for `ace::network::state_view_bcs` (`ace::network_view::StateView`). */

import { AccountAddress, Deserializer } from '@aptos-labs/ts-sdk';

import type { EpochSpec, SecretRequest } from './epoch-spec';

/** `pke::EncryptionKey`: scheme tag (2 = X-Wing) and the scheme's byte fields. */
export interface EncryptionKeyView {
    scheme: number;
    fields: Uint8Array[];
}

export interface NodeView {
    addr: AccountAddress;
    /** The endpoint the node registered with the epoch change that set up the epoch. */
    endpoint: string | undefined;
    /** The key the node registered with that epoch change (its request-envelope key). */
    epochKey: EncryptionKeyView | undefined;
}

export interface SecretView {
    keypairId: AccountAddress;
    session: AccountAddress;
    expectedUsage: bigint;
    note: string;
}

export interface ProposalView {
    epochSpec: EpochSpec;
    description: string;
    targetEpoch: bigint;
    votingSession: AccountAddress;
    votes: boolean[];
    votingPassed: boolean;
}

export interface EpochChangeView {
    triggeringProposalIdx: bigint | undefined;
    sessionAddr: AccountAddress;
    nxtNodes: AccountAddress[];
    nextVersion: AccountAddress;
    failed: boolean;
}

export interface StateView {
    version: AccountAddress;
    /** `0x0` while this version runs the network. */
    successor: AccountAddress;
    epoch: bigint;
    epochStartTimeMicros: bigint;
    epochDurationMicros: bigint;
    nodes: NodeView[];
    secrets: SecretView[];
    epochChange: AccountAddress;
    previousEpochChange: AccountAddress;
    /** proposals[i]: node i's proposal in this epoch. */
    proposals: (ProposalView | undefined)[];
    epochChangeInfo: EpochChangeView | undefined;
}

type Read<T> = (d: Deserializer) => T;

const vec = <T>(read: Read<T>): Read<T[]> => (d) => {
    const n = d.deserializeUleb128AsU32();
    const out: T[] = [];
    for (let i = 0; i < n; i++) out.push(read(d));
    return out;
};

const opt = <T>(read: Read<T>): Read<T | undefined> => (d) => {
    const tag = d.deserializeUleb128AsU32();
    if (tag > 1) throw new Error(`state view: bad option tag ${tag}`);
    return tag === 1 ? read(d) : undefined;
};

const addr: Read<AccountAddress> = (d) => AccountAddress.deserialize(d);
const u64: Read<bigint> = (d) => d.deserializeU64();
const str: Read<string> = (d) => d.deserializeStr();
const bool: Read<boolean> = (d) => d.deserializeBool();

/** ElGamal: (enc_base, public_point); HPKE and X-Wing: pk. */
const encryptionKey: Read<EncryptionKeyView> = (d) => {
    const scheme = d.deserializeUleb128AsU32();
    if (scheme > 2) throw new Error(`state view: unknown pke scheme ${scheme}`);
    const fields: Uint8Array[] = [];
    for (let i = 0; i < (scheme === 0 ? 2 : 1); i++) fields.push(d.deserializeBytes());
    return { scheme, fields };
};

const nodeView: Read<NodeView> = (d) => ({ addr: addr(d), endpoint: opt(str)(d), epochKey: opt(encryptionKey)(d) });

const secretView: Read<SecretView> = (d) => ({
    keypairId: addr(d), session: addr(d), expectedUsage: u64(d), note: str(d),
});

const secretRequest: Read<SecretRequest> = (d) => ({ expectedUsage: u64(d), note: str(d) });

const epochSpec: Read<EpochSpec> = (d) => {
    const variant = d.deserializeUleb128AsU32();
    if (variant !== 0) throw new Error(`state view: unknown EpochSpec variant ${variant}`);
    return {
        version: addr(d),
        nodes: vec(addr)(d),
        epochDurationSecs: u64(d),
        secretsToRetain: vec(addr)(d),
        newSecrets: vec(secretRequest)(d),
    };
};

const proposalView: Read<ProposalView> = (d) => ({
    epochSpec: epochSpec(d),
    description: str(d),
    targetEpoch: u64(d),
    votingSession: addr(d),
    votes: vec(bool)(d),
    votingPassed: bool(d),
});

const epochChangeView: Read<EpochChangeView> = (d) => ({
    triggeringProposalIdx: opt(u64)(d),
    sessionAddr: addr(d),
    nxtNodes: vec(addr)(d),
    nextVersion: addr(d),
    failed: bool(d),
});

export function parseStateView(bytes: Uint8Array): StateView {
    const d = new Deserializer(bytes);
    const view: StateView = {
        version: addr(d),
        successor: addr(d),
        epoch: u64(d),
        epochStartTimeMicros: u64(d),
        epochDurationMicros: u64(d),
        nodes: vec(nodeView)(d),
        secrets: vec(secretView)(d),
        epochChange: addr(d),
        previousEpochChange: addr(d),
        proposals: vec(opt(proposalView))(d),
        epochChangeInfo: opt(epochChangeView)(d),
    };
    if (d.remaining() !== 0) throw new Error(`state view: ${d.remaining()} trailing bytes`);
    return view;
}
