// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Handler mode: user requests only, answered from the state store the maintainer writes.

use crate::capacity::{admin_status_port, resolve_max_concurrent};
use crate::config::ChainRpcConfig;
use crate::http_server::{self, DependencyTarget, NodeStatus, PublicNodeConfig, PublicServerConfig};
use crate::secrets::StoreSecrets;
use crate::{pq, wlog};
use anyhow::Result;
use std::sync::Arc;
use tokio::sync::{oneshot, Semaphore};

/// Serve `POST /` on `port` until `shutdown_rx` fires, from the epoch keys and shares in
/// `state_store`. Peers pull PQ dealings and masked openings from the registered
/// (handler-facing) endpoint; the handler forwards those pulls to the maintainer, whose protocols
/// answer them.
pub(crate) async fn run_handler(
    state_store: String,
    maintainer_url: String,
    port: u16,
    chain_rpc: ChainRpcConfig,
    max_concurrent: Option<usize>,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<()> {
    wlog!("network-node: starting handler-only (maintainer_url={})", maintainer_url);
    let secrets = StoreSecrets::new(crate::state_store::init_or_get(&state_store).await?);
    let max_concurrent_requests = resolve_max_concurrent(max_concurrent);
    let mut dependencies = vec![DependencyTarget::http_json("maintainer_status_api", format!("{}/status", maintainer_url.trim_end_matches('/')))];
    dependencies.extend(http_server::chain_rpc_dependency_targets(&chain_rpc));
    let mut public_config = PublicNodeConfig::new("handler");
    public_config.user_server = Some(PublicServerConfig { port });
    public_config.max_concurrent_requests = Some(max_concurrent_requests);
    public_config.maintainer_url = Some(maintainer_url.clone());
    let state = http_server::AppState {
        secrets: Some(Arc::new(secrets)),
        chain_rpc: Arc::new(chain_rpc),
        concurrency: Arc::new(Semaphore::new(max_concurrent_requests)),
        status: Arc::new(NodeStatus::new(public_config, dependencies)),
    };
    if let Some(admin_port) = admin_status_port(port) {
        tokio::spawn(http_server::run_user_admin_server(admin_port, state.clone()));
    }
    let pq_proxy = pq::pq_router(pq::PqServeTarget::proxy_to(&maintainer_url));
    tokio::spawn(http_server::run_user_server(port, state, Some(pq_proxy)));
    let _ = shutdown_rx.await;
    wlog!("network-node: handler shutdown signal received.");
    Ok(())
}
