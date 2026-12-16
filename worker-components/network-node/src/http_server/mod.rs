// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! HTTP server that handles `POST /` requests for threshold-IBE partial key extraction.
//!
//! Request body: hex-encoded PKE ciphertext encrypted to this node's registered
//! key. The plaintext is a BCS [`crate::verify::WorkerRequest`].
//! Response body: hex-encoded PKE ciphertext encrypted to the client's key. The
//! plaintext is a BCS `tibe.IdentityDecryptionKeyShare` for decryption flows,
//! or a BCS `ThresholdVrfShare` for tVRF.
//!
//! Post-quantum threshold PRF (`WorkerRequest::PqPrf`, wire-formats §2.9): the body is instead an
//! X-Wing ciphertext to this node's per-epoch `pq_share_key` (with associated data binding the
//! epoch change the key is registered for), and the response is the pilvi partial (`01 02 i ‖ 3040 B`) X-Wing-encrypted to the
//! client's key. A node without an epoch key or a share answers 503 / 404 with a text body.
//!
//! Every request emits one JSON-formatted log line tagged with
//! `message=ACE_REQUEST_HANDLING_SUMMARY` and
//! `event_name=ACE_REQUEST_HANDLING_SUMMARY`.

mod flows;
mod outcome;
mod request;
mod serve;
mod shares;
mod state;
mod status;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_pq_prf;
#[cfg(test)]
mod tests_support;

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
