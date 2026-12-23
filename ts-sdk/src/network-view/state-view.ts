// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress, Deserializer } from "@aptos-labs/ts-sdk";
import * as pke from "../pke";
import { deserializeAddressOrNone, deserializeOption, deserializeVector, parseAll } from "./bcs";
import { EpochSpec } from "./epoch-spec";
import { Handoff } from "./handoff";
import { Secret } from "./secret";

/** Mirrors `ace::network_view::NodeView`: a committee member. */
export class NodeView {
    constructor(
        readonly addr: AccountAddress,
        /** The endpoint it registered with the epoch's epoch change. Undefined if it did not
         *  register (or the epoch has no epoch change). */
        readonly endpoint: string | undefined,
        /** The key it registered with the epoch's epoch change: its request-envelope key for
         *  the epoch. Undefined likewise. */
        readonly epochKey: pke.EncryptionKey | undefined,
    ) {}

    static deserialize(d: Deserializer): NodeView {
        const addr = AccountAddress.deserialize(d);
        const endpoint = deserializeOption(d, (d) => d.deserializeStr(), "NodeView.endpoint");
        const epochKey = deserializeOption(
            d, (d) => pke.EncryptionKey.deserialize(d).unwrapOrThrow("NodeView.epoch_key"), "NodeView.epoch_key",
        );
        return new NodeView(addr, endpoint, epochKey);
    }
}

/** Mirrors `ace::network_view::ProposalView`: a current node's proposal in this epoch. */
export class ProposalView {
    constructor(
        readonly epochSpec: EpochSpec,
        readonly description: string,
        readonly targetEpoch: number,
        readonly votingSession: AccountAddress,
        /** votes[i]: the current committee's node i voted for it. */
        readonly votes: boolean[],
        /** Enough votes to pass (n - f of the current committee). */
        readonly votingPassed: boolean,
    ) {}

    voteCount(): number {
        return this.votes.filter(Boolean).length;
    }

    static deserialize(d: Deserializer): ProposalView {
        const epochSpec = EpochSpec.deserialize(d);
        const description = d.deserializeStr();
        const targetEpoch = Number(d.deserializeU64());
        const votingSession = AccountAddress.deserialize(d);
        const votes = deserializeVector(d, (d) => d.deserializeBool());
        const votingPassed = d.deserializeBool();
        return new ProposalView(epochSpec, description, targetEpoch, votingSession, votes, votingPassed);
    }
}

/** Mirrors `ace::network_view::EpochChangeView`: the running epoch change. */
export class EpochChangeView {
    constructor(
        /** The proposal slot that started it; undefined for a scheduled resharing. */
        readonly triggeringProposalIdx: number | undefined,
        readonly sessionAddr: AccountAddress,
        readonly nxtNodes: AccountAddress[],
        /** The version that runs the network after this epoch change. */
        readonly nextVersion: AccountAddress,
        /** The attempt FAILED (final; the next `touch` rolls back). */
        readonly failed: boolean,
    ) {}

    static deserialize(d: Deserializer): EpochChangeView {
        const idx = deserializeOption(d, (d) => Number(d.deserializeU64()), "EpochChangeView.triggering_proposal_idx");
        const sessionAddr = AccountAddress.deserialize(d);
        const nxtNodes = deserializeVector(d, (d) => AccountAddress.deserialize(d));
        const nextVersion = AccountAddress.deserialize(d);
        const failed = d.deserializeBool();
        return new EpochChangeView(idx, sessionAddr, nxtNodes, nextVersion, failed);
    }
}

/**
 * Mirrors `ace::network_view::StateView`, the BCS returned by `<version>::network::state_view_bcs()`:
 * one snapshot of everything nodes, SDKs and the CLI read.
 */
export class StateView {
    constructor(
        /** The version this view was read from. */
        readonly version: AccountAddress,
        /** The version this one handed over to; undefined while this one runs the network. */
        readonly successor: AccountAddress | undefined,
        readonly epoch: number,
        readonly epochStartTimeMicros: bigint,
        readonly epochDurationMicros: bigint,
        /** The committee, in order. */
        readonly nodes: NodeView[],
        readonly secrets: Secret[],
        /** The epoch change that set up the epoch (undefined: none). */
        readonly epochChange: AccountAddress | undefined,
        /** `epochChange` of the previous epoch (undefined: none). */
        readonly previousEpochChange: AccountAddress | undefined,
        /** proposals[i]: node i's proposal in this epoch. */
        readonly proposals: (ProposalView | undefined)[],
        readonly epochChangeInfo: EpochChangeView | undefined,
    ) {}

    nodeAddrs(): AccountAddress[] {
        return this.nodes.map((n) => n.addr);
    }

    /** The committee index of `addr`, or -1. */
    nodeIndex(addr: AccountAddress): number {
        return this.nodes.findIndex((n) => n.addr.equals(addr));
    }

    isEpochChanging(): boolean {
        return this.epochChangeInfo !== undefined;
    }

    /** The proposals with their slot (the proposer's committee index). */
    activeProposals(): { slot: number; proposal: ProposalView }[] {
        return this.proposals.flatMap((p, slot) => (p === undefined ? [] : [{ slot, proposal: p }]));
    }

    findSecret(keypairId: AccountAddress): Secret | undefined {
        return this.secrets.find((s) => s.keypairId.equals(keypairId));
    }

    static deserialize(d: Deserializer): StateView {
        const version = AccountAddress.deserialize(d);
        const successor = deserializeAddressOrNone(d);
        const epoch = Number(d.deserializeU64());
        const start = d.deserializeU64();
        const duration = d.deserializeU64();
        const nodes = deserializeVector(d, (d) => NodeView.deserialize(d));
        const secrets = deserializeVector(d, (d) => Secret.deserialize(d));
        const epochChange = deserializeAddressOrNone(d);
        const previous = deserializeAddressOrNone(d);
        const proposals = deserializeVector(d, (d) => deserializeOption(d, (d) => ProposalView.deserialize(d), "StateView.proposals"));
        const info = deserializeOption(d, (d) => EpochChangeView.deserialize(d), "StateView.epoch_change_info");
        return new StateView(version, successor, epoch, start, duration, nodes, secrets, epochChange, previous, proposals, info);
    }

    static fromBytes(bytes: Uint8Array): StateView {
        return parseAll(bytes, (d) => StateView.deserialize(d), "StateView");
    }

    /**
     * The state `version` starts from when it is activated: the handoff it received through the
     * core, with no proposals and no epoch change running.
     */
    static fromHandoff(version: AccountAddress, h: Handoff): StateView {
        const nodes = h.nodes.map((addr, i) => new NodeView(addr, h.endpoints[i]!, h.epochKeys[i]));
        const proposals = h.nodes.map(() => undefined);
        return new StateView(
            version, undefined, h.epoch, h.epochStartTimeMicros, h.epochDurationMicros, nodes, h.secrets,
            h.epochChange, h.previousEpochChange, proposals, undefined,
        );
    }
}
