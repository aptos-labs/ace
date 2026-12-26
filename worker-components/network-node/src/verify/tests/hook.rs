// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The app hook's view call: function name, argument bytes, and which answers serve.

use serde_json::{json, Value};

use super::payload;
use crate::verify::hook::{hook_args, hook_function, verdict};
use crate::verify::{verify_pq_prf, ContractId};
use crate::ChainRpcConfig;

#[test]
fn hook_function_and_arguments() {
    let p = payload();
    let ContractId::Aptos(contract) = &p.contract_id else { unreachable!() };
    assert_eq!(
        hook_function(contract),
        format!("0x{}::my_module::on_ace_prf_request", "cd".repeat(32))
    );
    // label, BCS(response_enc_key) (tag 2, ULEB(4), 4×0x33), proof.
    assert_eq!(hook_args(&p), [json!("0x01020304"), json!("0x020433333333"), json!("0x556677")]);
}

#[test]
fn only_a_single_true_serves() {
    assert!(verdict("f", &[json!(true)]).is_ok());
    for refused in [vec![json!(false)], vec![json!("true")], vec![json!(1)], vec![], vec![json!(true), json!(true)]] {
        assert!(verdict("f", &refused).is_err(), "{refused:?}");
    }
    let err = verdict("0x1::app::on_ace_prf_request", &[Value::Bool(false)]).unwrap_err().to_string();
    assert!(err.contains("denied") && err.contains("on_ace_prf_request"), "{err}");
}

#[tokio::test]
async fn a_solana_contract_is_refused_before_any_view_call() {
    let mut p = payload();
    // ContractId::Solana { known_chain_name: "devnet", program_id: [1; 32] }, from its BCS.
    let mut solana = vec![1u8, 6];
    solana.extend_from_slice(b"devnet");
    solana.push(32);
    solana.extend_from_slice(&[0x01; 32]);
    p.contract_id = bcs::from_bytes(&solana).unwrap();
    let rpc = |name: &str| vss_common::AptosRpc::new(format!("https://{name}.invalid/v1"));
    let chain_rpc = ChainRpcConfig {
        aptos_mainnet: rpc("mainnet"),
        aptos_testnet: rpc("testnet"),
        aptos_localnet: rpc("localnet"),
        aptos_shelbynet: rpc("shelbynet"),
        aptos_shelby_private_beta: None,
    };
    let err = verify_pq_prf(&p, &chain_rpc).await.unwrap_err().to_string();
    assert!(err.contains("require an Aptos contract"), "{err}");
}
