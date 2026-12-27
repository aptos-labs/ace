// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Wire-format types of the request the node serves, and its policy check.
//!
//! The node serves one request kind, [`WorkerRequest::PqPrf`]: a partial evaluation of a
//! post-quantum threshold PRF secret (`docs/auditor/wire-formats.md` §3.3). ACE does not
//! authenticate the requester: the request carries an opaque `proof`, and the app's Aptos view
//! `on_ace_prf_request(label, response_enc_key, proof)` alone decides whether it is served. The
//! layout mirrors the TS SDK and is decoded in one shot with `bcs::from_bytes`.
//!
//! Module layout:
//!   - `verify` (this file): the PQ PRF payload, its derivation input and associated data
//!   - `worker_request`: the outer [`WorkerRequest`] enum
//!   - `contract_id`: [`ContractId`]
//!   - `hook`: the call to the app's `on_ace_prf_request` view

mod contract_id;
mod hook;
#[cfg(test)]
mod tests;
mod worker_request;

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use vss_common::pke::{Ciphertext, EncryptionKey};

use crate::ChainRpcConfig;

pub use self::contract_id::{AptosContractId, ContractId, SolanaContractId};
pub use self::hook::PRF_HOOK;
pub use self::worker_request::{WorkerRequest, PQ_PRF_VARIANT};

/// A post-quantum threshold-PRF request (`WorkerRequest::PqPrf`). `epoch_change` is the address
/// of the `epoch_change` session that set up the current epoch (the `epoch_change` field of
/// `network::state_view_bcs`): PQ shares and the request-envelope key are indexed by epoch
/// change. `response_enc_key` must be X-Wing. `proof` is opaque to ACE: the app's hook receives
/// it with `label` and `response_enc_key` and must bind the response key in its check. Wire
/// format: `docs/auditor/wire-formats.md` §3.3.
#[derive(Serialize, Deserialize)]
pub struct PqPrfRequestPayload {
    pub keypair_id: [u8; 32],
    pub epoch_change: [u8; 32],
    pub contract_id: ContractId,
    pub label: Vec<u8>,
    pub response_enc_key: EncryptionKey,
    pub proof: Vec<u8>,
}

/// The HTTP body of a PQ request, as BCS (hex-encoded on the wire): the epoch the request is for,
/// in the clear so the node finds that epoch's key at once, and the X-Wing ciphertext of the BCS
/// [`WorkerRequest`], encrypted to the node's key for that epoch (`docs/auditor/wire-formats.md`
/// §3.1).
#[derive(Serialize, Deserialize)]
pub struct PqEnvelope {
    pub epoch: u64,
    pub ct: Ciphertext,
}

/// Domain prefix of the PQ request envelope's X-Wing associated data (`‖ epoch change (32)`).
pub const PQ_PRF_REQUEST_AD_DST: &[u8] = b"ACE-PQPRF-v1/request";
/// Domain prefix of the PQ response's X-Wing associated data (`‖ SHA3-256(BCS(payload))`).
pub const PQ_PRF_RESPONSE_AD_DST: &[u8] = b"ACE-PQPRF-v1/response";
/// Separator at the front of the derivation input `x` (wire-formats.md §3.3).
pub const DERIVATION_INPUT_DST: &str = "ACE-PQPRF-v1/input";

/// X-Wing associated data of a PQ request envelope encrypted to the worker's key registered
/// for `epoch_change`: `"ACE-PQPRF-v1/request" ‖ epoch_change` (52 bytes).
pub fn pq_prf_request_ad(epoch_change: &[u8; 32]) -> Vec<u8> {
    let mut ad = PQ_PRF_REQUEST_AD_DST.to_vec();
    ad.extend_from_slice(epoch_change);
    ad
}

impl PqPrfRequestPayload {
    /// The derivation input `x` (wire-formats.md §3.3):
    /// `BCS("ACE-PQPRF-v1/input") ‖ keypair_id ‖ BCS(contract_id) ‖ BCS(label)`.
    /// Recomputed by the worker from the payload; never taken from the client.
    pub fn derivation_input(&self) -> Vec<u8> {
        let mut x = bcs::to_bytes(DERIVATION_INPUT_DST).expect("BCS");
        x.extend_from_slice(&self.keypair_id);
        x.extend(bcs::to_bytes(&self.contract_id).expect("BCS"));
        x.extend(bcs::to_bytes(&self.label).expect("BCS"));
        x
    }

    /// `BCS(pke::EncryptionKey)` of the response key: the bytes the app's hook receives as
    /// `response_enc_key` (`02 c0 09 ‖ 1216 B` for X-Wing).
    pub fn response_enc_key_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&self.response_enc_key).expect("BCS")
    }

    /// X-Wing associated data of the response: `"ACE-PQPRF-v1/response" ‖ SHA3-256(BCS(self))`.
    pub fn response_ad(&self) -> Vec<u8> {
        use sha3::{Digest, Sha3_256};
        let digest: [u8; 32] = Sha3_256::digest(bcs::to_bytes(self).expect("BCS")).into();
        let mut ad = PQ_PRF_RESPONSE_AD_DST.to_vec();
        ad.extend_from_slice(&digest);
        ad
    }
}

/// The policy check of a PQ threshold-PRF request: the contract is on Aptos and its
/// `on_ace_prf_request(label, response_enc_key, proof)` view returns `true`.
pub async fn verify_pq_prf(payload: &PqPrfRequestPayload, chain_rpc: &ChainRpcConfig) -> Result<()> {
    let ContractId::Aptos(contract) = &payload.contract_id else {
        return Err(anyhow!("PQ PRF requests require an Aptos contract"));
    };
    hook::check_prf_hook(contract, payload, chain_rpc).await
}
