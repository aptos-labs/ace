// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The maintainer process's HTTP servers: the user-request server of a monolith, the
//! pull server of a maintainer, each with its loopback admin status server. Both serve the PQ
//! pull route when the PQ node runs.

use super::NodeIdentity;
use crate::capacity::{admin_status_port, resolve_max_concurrent};
use crate::config::HandlerLocalConfig;
use crate::http_server::{self, DependencyTarget, NodeStatus, PublicNodeConfig, PublicServerConfig};
use crate::secrets::RequestSecrets;
use axum::Router;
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
    pq: Option<Router>,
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
    tokio::spawn(http_server::run_user_server(h.port, state, pq));
}

/// Maintainer mode: the PQ pull route on `port`, for peers and handlers to pull from.
pub(super) fn spawn_pull_server(port: u16, node: &NodeIdentity, pq: Option<Router>) {
    let mut public_config = node.public_config("maintainer");
    public_config.pull_server = Some(PublicServerConfig { port });
    let state = http_server::PullServerState {
        status: Arc::new(NodeStatus::new(public_config, vec![node.deployment_dependency()])),
    };
    if let Some(admin_port) = admin_status_port(port) {
        tokio::spawn(http_server::run_pull_admin_server(admin_port, state.clone()));
    }
    tokio::spawn(http_server::run_pull_server(port, state, pq));
}
