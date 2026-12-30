// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The maintainer (monolith and maintainer modes): one network-state read every
//! [`ITERATION_INTERVAL`] ([`network::NetworkLoop`]), the PQ node when a state store is
//! configured, and this process's HTTP servers ([`servers`]).

mod network;
mod servers;

use crate::config::{HandlerLocalConfig, MaintainerConfig};
use crate::secrets::{RequestSecrets, StoreSecrets};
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
/// server (monolith); the maintainer data server (peer port) comes up with the first thing the PQ node serves, and the status at once.
pub(crate) async fn run_with_maintainer(
    config: MaintainerConfig,
    handler_local: Option<HandlerLocalConfig>,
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
    if let Some(h) = handler_local {
        let secrets = pq.as_ref().map(|m| Arc::new(StoreSecrets::new(m.store())) as Arc<dyn RequestSecrets>);
        servers::spawn_user_server(h, &node, secrets);
    }
    let status = config.peer_port.map(|port| (port, servers::maintainer_status(port, &node)));

    let mut network = network::NetworkLoop::new(node, sk, pq)?;
    let mut interval = tokio::time::interval(ITERATION_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                wlog!("network-node: shutdown signal received.");
                return Ok(());
            }
            _ = interval.tick() => {
                if let Some((port, status)) = &status {
                    servers::serve_status(*port, status).await;
                }
                network.iterate().await
            }
        }
    }
}

/// The PQ node, if a state store is configured.
async fn start_pq(config: &MaintainerConfig, node: &NodeIdentity) -> Result<Option<Arc<pq::PqMaintainer>>> {
    let Some(state_store) = config.state_store.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        wlog!("network-node: no state store: maintaining the network only (no PQ secrets)");
        return Ok(None);
    };
    let endpoint = |value: &Option<String>, what: &str| {
        value.clone().filter(|e| !e.is_empty()).ok_or_else(|| anyhow::anyhow!("{what} is required with a state store"))
    };
    let user_endpoint = endpoint(&config.user_endpoint, "--user-endpoint (ACE_USER_ENDPOINT / ACE_CONFIG_JSON.userEndpoint)")?;
    let peer_endpoint = endpoint(&config.peer_endpoint, "--peer-endpoint (ACE_PEER_ENDPOINT / ACE_CONFIG_JSON.peerEndpoint)")?;
    let peer_port = config.peer_port.ok_or_else(|| anyhow::anyhow!("--peer-port is required with a state store"))?;
    let connect = pq::Connect {
        rpc_url: config.ace_deployment_api.clone(),
        rpc_api_key: config.ace_deployment_apikey.clone(),
        rpc_gas_key: config.ace_deployment_gaskey.clone(),
        ace_core: node.core.clone(),
        account_addr: node.account_addr.clone(),
        account_sk_hex: config.account_sk_hex.clone(),
        state_store: state_store.to_string(),
        peer_port: Some(peer_port),
    };
    Ok(Some(pq::PqMaintainer::start(connect, user_endpoint, peer_endpoint).await?))
}
