// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The maintainer (monolith and maintainer modes): one network-state read every
//! [`ITERATION_INTERVAL`] ([`network::NetworkLoop`]), the PQ node when a state store is
//! configured, and this process's HTTP servers ([`servers`]).

mod network;
mod servers;

use crate::config::{HandlerLocalConfig, MaintainerConfig};
use crate::secrets::LocalSecrets;
use crate::{pq, wlog};
use anyhow::Result;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use vss_common::{normalize_account_addr, parse_ed25519_signing_key_hex, AptosRpc};

/// How often the maintainer reads the network state.
const ITERATION_INTERVAL: Duration = Duration::from_secs(5);

/// This node on the deployment: the fullnode client, its account, the core address.
pub(crate) struct NodeIdentity {
    pub rpc: AptosRpc,
    pub account_addr: String,
    pub core: String,
}

/// Run the maintainer until `shutdown_rx` fires: with `handler_local`, also the user-request
/// server (monolith); with `secrets_server_port`, the `/secrets` server (maintainer mode).
pub(crate) async fn run_with_maintainer(
    config: MaintainerConfig,
    handler_local: Option<HandlerLocalConfig>,
    secrets_server_port: Option<u16>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Result<()> {
    let rpc = AptosRpc::new_with_gas_key(
        config.ace_deployment_api.clone(),
        config.ace_deployment_apikey.clone(),
        config.ace_deployment_gaskey.clone(),
    );
    let sk = parse_ed25519_signing_key_hex(&config.account_sk_hex)?;
    let node = NodeIdentity {
        rpc,
        account_addr: normalize_account_addr(&config.account_addr),
        core: normalize_account_addr(&config.ace_deployment_addr),
    };
    wlog!("network-node: starting (account={} core={})", node.account_addr, node.core);

    let pq = start_pq(&config, &node).await?;
    let pq_routes = || pq.as_ref().map(|m| pq::pq_router(m.serve_target()));
    let local = LocalSecrets::new();
    if let Some(h) = handler_local {
        servers::spawn_user_server(h, &node, &local, pq_routes());
    }
    if let Some(port) = secrets_server_port {
        servers::spawn_secrets_server(port, &node, &local, pq_routes());
    }

    let mut network = network::NetworkLoop::new(node, sk, pq, local)?;
    let mut interval = tokio::time::interval(ITERATION_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                wlog!("network-node: shutdown signal received.");
                return Ok(());
            }
            _ = interval.tick() => network.iterate().await,
        }
    }
}

/// The PQ node, if a state store is configured.
async fn start_pq(config: &MaintainerConfig, node: &NodeIdentity) -> Result<Option<Arc<pq::PqMaintainer>>> {
    let Some(state_store) = config.state_store.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        wlog!("network-node: no state store: maintaining the network only (no PQ secrets)");
        return Ok(None);
    };
    let endpoint = config.endpoint.clone().filter(|e| !e.is_empty()).ok_or_else(|| {
        anyhow::anyhow!("--endpoint (ACE_ENDPOINT / ACE_CONFIG_JSON.endpoint) is required with a state store")
    })?;
    let connect = pq::Connect {
        rpc_url: config.ace_deployment_api.clone(),
        rpc_api_key: config.ace_deployment_apikey.clone(),
        rpc_gas_key: config.ace_deployment_gaskey.clone(),
        // The maintainer follows version handoffs: each call goes to the version that created
        // the session it is about.
        ace_contract: None,
        account_addr: node.account_addr.clone(),
        account_sk_hex: config.account_sk_hex.clone(),
        state_store: state_store.to_string(),
    };
    Ok(Some(pq::PqMaintainer::start(connect, endpoint).await?))
}
