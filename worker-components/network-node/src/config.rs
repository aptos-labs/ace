// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! What [`crate::run`] is started with.

use anyhow::{anyhow, Result};
use vss_common::AptosRpc;

/// The Aptos REST clients user-request verification reads from, by chain id. Built once at
/// startup and shared across all requests.
pub struct ChainRpcConfig {
    pub aptos_mainnet: AptosRpc,                     // chain_id=1
    pub aptos_testnet: AptosRpc,                     // chain_id=2
    pub aptos_localnet: AptosRpc,                    // chain_id=4
    pub aptos_shelbynet: AptosRpc,                   // chain_id=119
    pub aptos_shelby_private_beta: Option<AptosRpc>, // chain_id=125
}

impl ChainRpcConfig {
    pub fn aptos_rpc_for_chain_id(&self, chain_id: u8) -> Result<&AptosRpc> {
        match chain_id {
            1 => Ok(&self.aptos_mainnet),
            2 => Ok(&self.aptos_testnet),
            4 => Ok(&self.aptos_localnet),
            119 => Ok(&self.aptos_shelbynet),
            125 => self.aptos_shelby_private_beta.as_ref().ok_or_else(|| {
                anyhow!(
                    "no Aptos RPC configured for chain_id 125 (shelby-private-beta); \
                     set --aptos-shelby-private-beta-api"
                )
            }),
            _ => Err(anyhow!("no Aptos RPC configured for chain_id {}", chain_id)),
        }
    }
}

/// Deployment mode (crate docs).
pub enum Mode {
    /// One process does everything. `handler` is `None` for deployments that only maintain
    /// (no user-request server).
    Monolith {
        maintainer: MaintainerConfig,
        handler: Option<HandlerLocalConfig>,
    },
    /// Maintenance only; serves the PQ pull route on `port`.
    Maintainer { maintainer: MaintainerConfig, port: u16 },
    /// Request handling only; reads its secrets from the state store the maintainer writes.
    Handler {
        state_store: String,
        maintainer_url: String,
        port: u16,
        chain_rpc: ChainRpcConfig,
        max_concurrent: Option<usize>,
    },
}

/// What the maintainer needs: the deployment, this node's account, the state store.
pub struct MaintainerConfig {
    pub ace_deployment_api: String,
    pub ace_deployment_apikey: Option<String>,
    pub ace_deployment_gaskey: Option<String>,
    /// The deployment's core address (`ace_core::core`).
    pub ace_deployment_addr: String,
    pub account_addr: String,
    pub account_sk_hex: String,
    /// `--state-store <url>` (file://, sqlite://, redis://, postgres://, s3://). `None`: no
    /// state store, and no PQ work (the maintainer still activates versions and touches).
    pub state_store: Option<String>,
    /// `--endpoint <url>`: where clients and peers reach this node. Registered with every
    /// epoch-change attempt the node takes part in, next to its epoch key. Required for PQ work.
    pub endpoint: Option<String>,
}

/// The user-request server of a monolith.
pub struct HandlerLocalConfig {
    pub port: u16,
    pub chain_rpc: ChainRpcConfig,
    pub max_concurrent: Option<usize>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rpc(label: &str) -> AptosRpc {
        AptosRpc::new(format!("https://{}.example/v1", label))
    }

    fn chain_rpc_config() -> ChainRpcConfig {
        ChainRpcConfig {
            aptos_mainnet: rpc("mainnet"),
            aptos_testnet: rpc("testnet"),
            aptos_localnet: rpc("localnet"),
            aptos_shelbynet: rpc("shelbynet"),
            aptos_shelby_private_beta: Some(rpc("shelby")),
        }
    }

    #[test]
    fn shelby_private_beta_uses_chain_id_125() {
        let cfg = chain_rpc_config();
        assert_eq!(cfg.aptos_rpc_for_chain_id(125).unwrap().base_url, "https://shelby.example/v1");
        assert!(cfg.aptos_rpc_for_chain_id(139).is_err());
    }

    #[test]
    fn shelbynet_uses_chain_id_119() {
        let cfg = chain_rpc_config();
        assert_eq!(cfg.aptos_rpc_for_chain_id(119).unwrap().base_url, "https://shelbynet.example/v1");
    }
}
