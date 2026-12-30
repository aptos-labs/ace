// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The app's policy hook: `<module_addr>::<module_name>::on_ace_prf_request(label: vector<u8>,
//! response_enc_key: vector<u8>, proof: vector<u8>): bool`, called as a view through the node's
//! RPC for the contract's chain (wire-formats.md §3.4). The RPC client's request timeout
//! bounds the call.

use anyhow::{anyhow, Result};
use serde_json::Value;
use vss_common::aptos::json_move_vec_u8_hex;

use super::{AptosContractId, PqPrfRequestPayload};
use crate::ChainRpcConfig;

/// Name of the app's view the node calls for every PQ PRF request.
pub const PRF_HOOK: &str = "on_ace_prf_request";

/// `0x<module_addr>::<module_name>::on_ace_prf_request`.
pub(super) fn hook_function(contract: &AptosContractId) -> String {
    format!("0x{}::{}::{}", hex::encode(contract.module_addr), contract.module_name, PRF_HOOK)
}

/// The view's arguments as `0x`-hex strings: `label`, `BCS(response_enc_key)`, `proof`.
pub(super) fn hook_args(payload: &PqPrfRequestPayload) -> [Value; 3] {
    [
        json_move_vec_u8_hex(&payload.label),
        json_move_vec_u8_hex(&payload.response_enc_key_bytes()),
        json_move_vec_u8_hex(&payload.proof),
    ]
}

/// `Ok` only if the view returns `true`.
pub(super) async fn check_prf_hook(
    contract: &AptosContractId,
    payload: &PqPrfRequestPayload,
    chain_rpc: &ChainRpcConfig,
) -> Result<()> {
    let rpc = chain_rpc.aptos_rpc_for_chain_id(contract.chain_id)?;
    let func = hook_function(contract);
    let result = rpc
        .call_view(&func, &hook_args(payload))
        .await
        .map_err(|e| anyhow!("app hook {}: view call failed: {}", func, e))?;
    verdict(&func, &result)
}

/// The view's answer: `Ok` only for exactly `[true]`.
pub(super) fn verdict(func: &str, result: &[Value]) -> Result<()> {
    match result {
        [Value::Bool(true)] => Ok(()),
        [returned] => Err(anyhow!("app hook {} denied the request (returned {})", func, returned)),
        _ => Err(anyhow!("app hook {}: expected one return value, got {}", func, result.len())),
    }
}
