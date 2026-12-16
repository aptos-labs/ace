// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Wire-format types of the request the node serves, and its proof-of-permission check.
//!
//! The node serves one request kind, [`WorkerRequest::PqPrf`]: a partial evaluation of a
//! post-quantum threshold PRF secret (`docs/auditor/wire-formats.md` §3.4). The layout mirrors
//! the TS SDK and is decoded in one shot with `bcs::from_bytes`. Aptos key and signature material
//! carries its own `pk_scheme` / `sig_scheme` wire tag, matching the TS SDK's inline layout.
//!
//! Module layout:
//!   - `verify` (this file): the PQ PRF payload, its derivation input and associated data
//!   - `worker_request`: the outer [`WorkerRequest`] enum
//!   - `contract_id`: [`ContractId`]
//!   - `pq_prf_aptos`: the policy check of a PQ PRF request
//!   - `shared::aptos`: Aptos account-proof verification

mod contract_id;
mod pq_prf_aptos;
mod shared;
#[cfg(test)]
mod tests;
mod worker_request;

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use vss_common::pke::EncryptionKey;

use crate::ChainRpcConfig;

pub use self::contract_id::{ContractId, SolanaContractId};
pub use self::shared::aptos::{
    AptosContractId, AptosProofOfPermission, AptosPublicKeyMaterial, AptosSignatureMaterial,
};
pub use self::worker_request::{WorkerRequest, PQ_PRF_VARIANT};

pub type AptosAccountSignatureProof = AptosProofOfPermission;

/// Fields of a post-quantum threshold-PRF request (`WorkerRequest::PqPrf`) that the account
/// signs over. `epoch_change` is the address of the `epoch_change` session that set up the
/// current epoch (the `epoch_change` field of `network::state_view_bcs`): PQ shares and the
/// request-envelope key are indexed by epoch change. `response_enc_key` must be X-Wing. Wire
/// format: `docs/auditor/wire-formats.md` §3.4.
#[derive(Serialize, Deserialize)]
pub struct PqPrfRequestPayload {
    pub keypair_id: [u8; 32],
    pub epoch_change: [u8; 32],
    pub contract_id: ContractId,
    pub label: Vec<u8>,
    pub account_address: [u8; 32],
    pub response_enc_key: EncryptionKey,
}

#[derive(Serialize, Deserialize)]
pub struct PqPrfRequest {
    pub payload: PqPrfRequestPayload,
    pub auth_proof: AptosAccountSignatureProof,
}

/// Domain prefix of the PQ request envelope's X-Wing associated data (`‖ epoch change (32)`).
pub const PQ_PRF_REQUEST_AD_DST: &[u8] = b"ACE-PQPRF-v1/request";
/// Domain prefix of the PQ response's X-Wing associated data (`‖ SHA3-256(BCS(payload))`).
pub const PQ_PRF_RESPONSE_AD_DST: &[u8] = b"ACE-PQPRF-v1/response";
/// Separator at the front of the derivation input `x`. Shared with the tVRF input on purpose
/// (wire-formats.md §3.4: `x` is the same bytes as the tVRF input).
pub const DERIVATION_INPUT_DST: &str = "ace.threshold-vrf.input.v1";

/// X-Wing associated data of a PQ request envelope encrypted to the worker's key registered
/// for `epoch_change`: `"ACE-PQPRF-v1/request" ‖ epoch_change` (52 bytes).
pub fn pq_prf_request_ad(epoch_change: &[u8; 32]) -> Vec<u8> {
    let mut ad = PQ_PRF_REQUEST_AD_DST.to_vec();
    ad.extend_from_slice(epoch_change);
    ad
}

impl PqPrfRequestPayload {
    /// 32-byte WebAuthn challenge:
    ///   `SHA3-256( SHA3-256(b"ACE::PqPrfRequestPayload") || BCS(self) )`
    pub fn to_webauthn_challenge(&self) -> Result<[u8; 32]> {
        use sha3::{Digest, Sha3_256};
        let seed: [u8; 32] = Sha3_256::digest(b"ACE::PqPrfRequestPayload").into();
        let body = bcs::to_bytes(self)
            .map_err(|e| anyhow!("PqPrfRequestPayload::to_webauthn_challenge: BCS encode: {}", e))?;
        let mut h = Sha3_256::new();
        h.update(seed);
        h.update(&body);
        Ok(h.finalize().into())
    }

    /// The derivation input `x` (wire-formats.md §3.4):
    /// `BCS("ace.threshold-vrf.input.v1") ‖ keypair_id ‖ BCS(contract_id) ‖ account_address ‖ BCS(label)`.
    /// Recomputed by the worker from the signed payload; never taken from the client.
    pub fn derivation_input(&self) -> Vec<u8> {
        let mut x = bcs::to_bytes(DERIVATION_INPUT_DST).expect("BCS");
        x.extend_from_slice(&self.keypair_id);
        x.extend(bcs::to_bytes(&self.contract_id).expect("BCS"));
        x.extend_from_slice(&self.account_address);
        x.extend(bcs::to_bytes(&self.label).expect("BCS"));
        x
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

/// Verify a PQ threshold-PRF request: the account proof signs the payload, the proof's account
/// is the payload's account, the key is still that account's on-chain auth key, and the app's
/// `on_ace_vrf_request` hook allows the request.
pub async fn verify_pq_prf(req: &PqPrfRequest, chain_rpc: &ChainRpcConfig) -> Result<()> {
    pq_prf_aptos::verify(req, chain_rpc).await
}
