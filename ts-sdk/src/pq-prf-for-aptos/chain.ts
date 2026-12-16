// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress } from "@aptos-labs/ts-sdk";
import { hexToBytes } from "@noble/hashes/utils";

import * as pke from "../pke";
import * as pilvi from "../pilvi";
import { AceDeployment, createAptos } from "../_internal/common";
import { USAGE_PILVI_DPRF_13824_Q318 } from "../network";
import * as networkView from "../network-view";

/**
 * The network's state through the core: `aceDeployment.contractAddr` is the core address C;
 * `C::core::current()` names the version X, and `X::network::state_view_bcs()` is the snapshot
 * the committee, the epoch keys and the current epoch change are taken from.
 */
export async function fetchStateView(aceDeployment: AceDeployment): Promise<networkView.StateView> {
    return networkView.fetchStateView(createAptos(aceDeployment), aceDeployment.contractAddr);
}

/**
 * `X::pq_share_key::get_key_bcs(worker, epoch_change)` of the current version X: the worker's
 * X-Wing key for that epoch change.
 */
export async function fetchWorkerPqKey(
    aceDeployment: AceDeployment, worker: string, epochChange: AccountAddress,
): Promise<pke.EncryptionKey> {
    const aptos = createAptos(aceDeployment);
    const version = await networkView.fetchCurrentVersion(aptos, aceDeployment.contractAddr);
    const [hex] = await aptos.view({
        payload: {
            function: `${version.toStringLong()}::pq_share_key::get_key_bcs`,
            typeArguments: [],
            functionArguments: [worker, epochChange.toStringLong()],
        },
    });
    return pke.EncryptionKey.fromBytes(hexToBytes((hex as string).replace(/^0x/, "")))
        .unwrapOrThrow(`ACE.PQPRF_Aptos: parse pq_share_key of ${worker} for epoch change ${epochChange.toStringLong()}`);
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
