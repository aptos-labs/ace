// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The maintainer process's HTTP surface: the user-request server of a monolith (the user port),
//! and the maintainer's health and status, served at its peer endpoint with what the protocols
//! serve ([`crate::maintainer_data_server`]). Each has a loopback admin status server.

use super::NodeIdentity;
use crate::capacity::{admin_status_port, resolve_max_concurrent};
use crate::config::HandlerLocalConfig;
use crate::http_server::{self, DependencyTarget, NodeStatus, PublicNodeConfig, PublicServerConfig};
use crate::maintainer_data_server::{self, Handler, ServeResult};
use crate::secrets::RequestSecrets;
use std::sync::Arc;
use tokio::sync::Semaphore;

impl NodeIdentity {
    fn public_config(&self, mode: &str) -> PublicNodeConfig {
        let mut config = PublicNodeConfig::new(mode);
        config.account_addr = Some(self.account_addr.clone());
        config.ace_deployment_addr = Some(self.core.clone());
        config
    }

    fn deployment_dependency(&self) -> DependencyTarget {
        DependencyTarget::aptos("ace_deployment_api", self.rpc.clone(), None)
    }
}

/// Monolith: `POST /` on `h.port`, answered from `secrets` (`None`: no state store).
pub(super) fn spawn_user_server(
    h: HandlerLocalConfig,
    node: &NodeIdentity,
    secrets: Option<Arc<dyn RequestSecrets>>,
) {
    let max_concurrent = resolve_max_concurrent(h.max_concurrent);
    let mut dependencies = vec![node.deployment_dependency()];
    dependencies.extend(http_server::chain_rpc_dependency_targets(&h.chain_rpc));
    let mut public_config = node.public_config("monolith");
    public_config.user_server = Some(PublicServerConfig { port: h.port });
    public_config.max_concurrent_requests = Some(max_concurrent);
    let state = http_server::AppState {
        secrets,
        chain_rpc: Arc::new(h.chain_rpc),
        concurrency: Arc::new(Semaphore::new(max_concurrent)),
        status: Arc::new(NodeStatus::new(public_config, dependencies)),
    };
    if let Some(admin_port) = admin_status_port(h.port) {
        tokio::spawn(http_server::run_user_admin_server(admin_port, state.clone()));
    }
    tokio::spawn(http_server::run_user_server(h.port, state));
}

/// The maintainer's status, with its loopback admin status server.
pub(super) fn maintainer_status(port: u16, node: &NodeIdentity) -> Arc<NodeStatus> {
    let mut public_config = node.public_config("maintainer");
    public_config.peer_server = Some(PublicServerConfig { port });
    let status = Arc::new(NodeStatus::new(public_config, vec![node.deployment_dependency()]));
    if let Some(admin_port) = admin_status_port(port) {
        let state = http_server::PullServerState { status: status.clone() };
        tokio::spawn(http_server::run_pull_admin_server(admin_port, state));
    }
    status
}

/// Serve `/healthz` and `/status` at the peer endpoint for another TTL (the first call starts the
/// server).
pub(super) async fn serve_status(port: u16, status: &Arc<NodeStatus>) {
    let items: [(&str, Arc<dyn Handler>); 2] =
        [("/healthz", Arc::new(Healthz)), ("/status", Arc::new(StatusItem(status.clone())))];
    for (path, handler) in items {
        if let Err(e) = maintainer_data_server::serve(port, path, handler).await {
            crate::wlog!("network-node: serve {path}: {e:#}");
        }
    }
}

struct Healthz;

#[async_trait::async_trait]
impl Handler for Healthz {
    async fn handle(&self) -> ServeResult {
        Ok(Vec::new())
    }
}

struct StatusItem(Arc<NodeStatus>);

#[async_trait::async_trait]
impl Handler for StatusItem {
    async fn handle(&self) -> ServeResult {
        serde_json::to_vec(&self.0.public_response()).map_err(|e| crate::maintainer_data_server::internal(e.into()))
    }
}
