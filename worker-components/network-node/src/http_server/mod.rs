// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! HTTP server that handles `POST /` requests for post-quantum threshold-PRF partial evaluations
//! (`WorkerRequest::PqPrf`, wire-formats §3).
//!
//! Request body: hex-encoded X-Wing ciphertext to this node's per-epoch `pq_share_key`, with
//! associated data binding the epoch change the key is registered for. The plaintext is a BCS
//! [`crate::verify::WorkerRequest`]. Response body: the pilvi partial (`01 02 i ‖ 3040 B`),
//! X-Wing-encrypted to the client's key. A node without an epoch key or a share answers 503 / 404
//! with a text body.
//!
//! Every request emits one JSON-formatted log line tagged with
//! `message=ACE_REQUEST_HANDLING_SUMMARY` and
//! `event_name=ACE_REQUEST_HANDLING_SUMMARY`.

mod flows;
mod outcome;
mod request;
mod serve;
mod state;
mod status;

#[cfg(test)]
mod tests;

/// The worker's PQ PRF partial for a payload (for the PQ node tests, `pq::tests`).
#[cfg(test)]
pub(crate) use self::flows::pq_prf::partial_bytes as pq_prf_partial_bytes;

pub use self::serve::{
    run_secrets_admin_server, run_secrets_server, run_user_admin_server, run_user_server,
};
pub use self::state::{AppState, SecretsServerState};
pub use self::status::{
    chain_rpc_dependency_targets, DependencyTarget, NodeStatus, PublicNodeConfig,
    PublicServerConfig,
};
