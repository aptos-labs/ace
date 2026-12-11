// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Policy check of a PQ threshold-PRF request (`WorkerRequest::PqPrf`). Same checks as the
//! threshold-VRF derive (`vrf_aptos`), over the PQ payload: the account proof signs the payload,
//! the proof's account is the payload's account, the key is still that account's on-chain auth
//! key, and the app's `on_ace_vrf_request(label, account, origin)` view returns `true`
//! (wire-formats.md §2.9, worker step 3).

use anyhow::{anyhow, Result};

use super::shared::aptos::{
    check_ace_request_hook, extract_request_origin, verify_account_proof, APTOS_VRF_HOOK,
};
use super::{ContractId, PqPrfRequest};
use crate::ChainRpcConfig;

pub(in crate::verify) async fn verify(req: &PqPrfRequest, chain_rpc: &ChainRpcConfig) -> Result<()> {
    let proof = &req.auth_proof;
    if proof.user_addr != req.payload.account_address {
        return Err(anyhow!(
            "verify_pq_prf_aptos: proof user_addr does not match payload account_address"
        ));
    }
    let contract = match &req.payload.contract_id {
        ContractId::Aptos(contract) => contract,
        ContractId::Solana(_) => {
            return Err(anyhow!("verify_pq_prf_aptos: PQ PRF requests require an Aptos contract"))
        }
    };
    verify_account_proof(&req.payload, contract.chain_id, proof, chain_rpc).await?;
    let origin = extract_request_origin(proof)?;
    check_ace_request_hook(
        contract,
        APTOS_VRF_HOOK,
        &req.payload.label,
        &req.payload.account_address,
        &origin,
        chain_rpc,
    )
    .await
}
