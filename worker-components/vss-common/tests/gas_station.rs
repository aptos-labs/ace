// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Manual integration test for the gas-station submission path.
//!
//! Submits `network::touch` (no arguments; a no-op unless the network has something to
//! advance) to the version that runs an ACE deployment on Aptos testnet, using the gas station
//! so that the account pays no gas.
//!
//! Run with:
//!   ACE_TEST_ACCOUNT_ADDR=0x... \
//!   ACE_TEST_ACCOUNT_SK=0x...   \
//!   ACE_TEST_VERSION_ADDR=0x... \
//!   ACE_TEST_GAS_KEY=...        \
//!   cargo test -p vss-common --test gas_station -- --ignored --nocapture
//!
//! `ACE_TEST_VERSION_ADDR` is the deployment's current version (`core::current()`).

use vss_common::AptosRpc;

fn require_env(var: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| panic!("env var {var} is required"))
}

#[test]
#[ignore]
fn test_gas_station_network_touch() {
    let rpc_url = std::env::var("ACE_TEST_RPC_URL")
        .unwrap_or_else(|_| "https://api.testnet.aptoslabs.com/v1".to_string());
    let rpc_apikey = std::env::var("ACE_TEST_RPC_APIKEY").ok();
    let gas_key = require_env("ACE_TEST_GAS_KEY");
    let account_addr = require_env("ACE_TEST_ACCOUNT_ADDR");
    let account_sk_hex = require_env("ACE_TEST_ACCOUNT_SK");
    let version_addr = require_env("ACE_TEST_VERSION_ADDR");

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let rpc = AptosRpc::new_with_gas_key(rpc_url, rpc_apikey, Some(gas_key));
        let sk = vss_common::parse_ed25519_signing_key_hex(&account_sk_hex)
            .expect("invalid account SK");
        let vk = sk.verifying_key();

        eprintln!("submitting network::touch via gas station...");
        let hash = rpc
            .submit_txn(&sk, &vk, &account_addr, &format!("{}::network::touch", version_addr), &[], &[])
            .await
            .expect("submit_txn failed");

        eprintln!("success: {hash}");
    });
}
