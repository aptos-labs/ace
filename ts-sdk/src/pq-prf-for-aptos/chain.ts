// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress } from "@aptos-labs/ts-sdk";

import * as pilvi from "../pilvi";
import { AceDeployment, createAptos } from "../_internal/common";
import { USAGE_PILVI_DPRF_13824_Q318 } from "../network";
import * as networkView from "../network-view";

/**
 * The network's state through the core: `aceDeployment.contractAddr` is the core address C;
 * `C::core::current()` names the version X, and `X::network::state_view_bcs()` is the snapshot
 * the committee, each node's endpoint and epoch key, and the current epoch change are taken
 * from.
 */
export async function fetchStateView(aceDeployment: AceDeployment): Promise<networkView.StateView> {
    return networkView.fetchStateView(createAptos(aceDeployment), aceDeployment.contractAddr);
}

/**
 * What a request for `keypairId` needs from the view: the current epoch change. Throws unless
 * the epoch has one, `keypairId` is a current secret with the PQ PRF usage, and the committee
 * size is supported.
 */
export function requestEpochChange(view: networkView.StateView, keypairId: AccountAddress): AccountAddress {
    if (view.epochChange === undefined) {
        throw new Error("ACE.PQPRF_Aptos: the current epoch has no epoch change (no post-quantum secret yet)");
    }
    const kid = keypairId.toStringLong();
    const secret = view.findSecret(keypairId);
    if (secret === undefined) {
        throw new Error(`ACE.PQPRF_Aptos: ${kid} is not a secret of the current epoch`);
    }
    if ((secret.expectedUsage & USAGE_PILVI_DPRF_13824_Q318) === 0n) {
        throw new Error(`ACE.PQPRF_Aptos: ${kid} is not a post-quantum PRF secret (usage ${secret.expectedUsage})`);
    }
    pilvi.thresholdForCommittee(view.nodes.length);
    return view.epochChange;
}
