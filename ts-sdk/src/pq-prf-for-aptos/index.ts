// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Post-quantum threshold PRF derive (`WorkerRequest::PqPrf`, docs/auditor/wire-formats.md §3).
 * Same request shape and authorization as the threshold VRF (`VRF_Aptos`), but:
 *
 * - `aceDeployment.contractAddr` is the network's core address C. Each request reads
 *   `C::core::current()` → X, then `X::network::state_view_bcs()` (`fetchStateView`): the
 *   committee, each node's endpoint and epoch key, the secrets and the current epoch change all
 *   come from that one snapshot;
 * - each request is X-Wing-encrypted to the worker's epoch key (its `pq_share_key` for the
 *   view's `epoch_change`, the address of the attempt's `epoch_change` session), with associated
 *   data binding that epoch-change id;
 * - each worker answers with a Pilvi partial (pilvi SPEC.md §4), X-Wing-encrypted to the
 *   session's response key with associated data binding the exact request;
 * - the client robust-decodes the partials (SPEC.md §5): a value is accepted only if some set of
 *   t + f responders has **every** t-subset reconstructing to it, with t = f + 1 and
 *   f = ⌊(n−1)/3⌋ derived from the committee size n. Otherwise it fails; it never returns a
 *   value that up to f faulty workers could have chosen.
 *
 * Output: `SHA3-256("ACE-PQPRF-v1/KDF" ‖ V ‖ x)`, 32 bytes.
 */

export { buildAptosWalletFullMessage } from "../ibe-for-aptos/aptos-wallet-message";
export { AptosAccountSignatureProof } from "../vrf-for-aptos";
export {
    DERIVATION_INPUT_DST,
    PqPrfRequest,
    PqPrfRequestPayload,
    REQUEST_AD_DST,
    RESPONSE_AD_DST,
    requestAd,
} from "./payload";
export { encryptRequest, openResponse } from "./envelope";
export { fetchStateView, fetchWorkerPqKey } from "./chain";
export { DerivationSession, derive } from "./session";
export type { RequestToSignArgs } from "./session";
