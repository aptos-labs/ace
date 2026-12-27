// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use tokio::sync::Semaphore;

use super::status::NodeStatus;
use crate::secrets::RequestSecrets;
use crate::ChainRpcConfig;

/// Shared state for the user-facing request handler.
#[derive(Clone)]
pub struct AppState {
    /// Where requests are answered from; `None`: the node has no state store.
    pub secrets: Option<Arc<dyn RequestSecrets>>,
    pub chain_rpc: Arc<ChainRpcConfig>,
    pub concurrency: Arc<Semaphore>,
    pub status: Arc<NodeStatus>,
}

/// The maintainer's own server: the pull route and its status.
#[derive(Clone)]
pub struct PullServerState {
    pub status: Arc<NodeStatus>,
}
