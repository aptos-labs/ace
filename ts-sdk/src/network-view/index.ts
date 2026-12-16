// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * The wire types and reads of an ACE network run through a core (`ace_core::core`): the core,
 * published once at the operator's account, names the version (a resource account holding the
 * protocol packages) that runs the network. Readers hold only the core address and read
 * `core::current()` → X, then `X::network::state_view_bcs()`, or the core's handoff while X
 * awaits activation (`fetchStateView`).
 *
 * - `StateView` (+ `NodeView`, `ProposalView`, `EpochChangeView`): `ace::network_view`.
 * - `EpochSpec`: `ace::epoch_spec`, the bytes `network::new_proposal` takes.
 * - `Handoff`: `ace::handoff`, the bytes `core::initialize` takes at genesis.
 * - `Secret`: `ace::secret_usage::Secret`. Secret requests reuse `network.SecretRequest`.
 *
 * Networks of the earlier layout (one contract address, `network::state_view_v0_bcs`) are read
 * with `network.State` instead.
 */

export { EpochSpec } from "./epoch-spec";
export { Handoff } from "./handoff";
export { Secret } from "./secret";
export { EpochChangeView, NodeView, ProposalView, StateView } from "./state-view";
export { fetchCurrentVersion, fetchHandoff, fetchIsActive, fetchStateView, fetchVersionStateView } from "./read";
