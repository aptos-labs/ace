// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use tower_http::cors::CorsLayer;

use super::request::handle_request;
use super::status::{DebugStatusResponse, PublicStatusResponse};
use super::state::{AppState, SecretsServerState};
use crate::secrets::SecretsSnapshotWire;
use crate::wlog;

/// Spawn the user-request server. Runs until the process exits. `pq`: the PQ inbound routes
/// (`crate::pq::pq_router`), served on the same port.
pub async fn run_user_server(port: u16, state: AppState, pq: Option<Router>) {
    serve(port, with_extra(user_router(state), pq), "http-server (user)").await;
}

fn with_extra(router: Router, extra: Option<Router>) -> Router {
    match extra {
        Some(e) => router.merge(e),
        None => router,
    }
}

pub async fn run_user_admin_server(port: u16, state: AppState) {
    serve_loopback(port, user_admin_router(state), "http-server (user-admin)").await;
}

/// `pq`: the PQ inbound routes, handled in this (maintainer) process; handlers forward theirs here.
pub async fn run_secrets_server(port: u16, state: SecretsServerState, pq: Option<Router>) {
    serve(port, with_extra(secrets_router(state), pq), "http-server (secrets)").await;
}

pub async fn run_secrets_admin_server(port: u16, state: SecretsServerState) {
    serve_loopback(
        port,
        secrets_admin_router(state),
        "http-server (secrets-admin)",
    )
    .await;
}

fn user_router(state: AppState) -> Router {
    Router::new()
        .route("/", post(handle_request))
        .route("/healthz", get(handle_healthz))
        .route("/status", get(handle_user_status))
        .with_state(state)
        .layer(CorsLayer::permissive())
}

fn user_admin_router(state: AppState) -> Router {
    Router::new()
        .route("/debug/status", get(handle_user_debug_status))
        .with_state(state)
}

fn secrets_router(state: SecretsServerState) -> Router {
    Router::new()
        .route("/secrets", get(handle_get_secrets))
        .route("/secrets/pq-share/:kid/:epoch_change", get(handle_get_pq_share))
        .route("/healthz", get(handle_secrets_healthz))
        .route("/status", get(handle_secrets_status))
        .with_state(state)
}

fn secrets_admin_router(state: SecretsServerState) -> Router {
    Router::new()
        .route("/debug/status", get(handle_secrets_debug_status))
        .with_state(state)
}

async fn handle_healthz() -> StatusCode {
    StatusCode::OK
}

async fn handle_user_status(State(state): State<AppState>) -> Json<PublicStatusResponse> {
    Json(state.status.public_response())
}

async fn handle_user_debug_status(State(state): State<AppState>) -> Json<DebugStatusResponse> {
    Json(state.status.debug_response().await)
}

async fn handle_get_secrets(State(state): State<SecretsServerState>) -> Json<SecretsSnapshotWire> {
    Json(state.local.snapshot_wire().await)
}

/// One PQ share's pilvi wire bytes, listed in `/secrets` by digest (wire-formats §11.9).
async fn handle_get_pq_share(
    State(state): State<SecretsServerState>,
    Path((kid, epoch_change)): Path<(String, String)>,
) -> Response {
    let Ok(ec) = crate::secrets::parse_epoch_change(&epoch_change) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match state.local.pq_share_body(&kid, &ec).await {
        Some(body) => (
            [(header::CONTENT_TYPE, "application/octet-stream")],
            body.to_vec(),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn handle_secrets_healthz() -> StatusCode {
    StatusCode::OK
}

async fn handle_secrets_status(
    State(state): State<SecretsServerState>,
) -> Json<PublicStatusResponse> {
    Json(state.status.public_response())
}

async fn handle_secrets_debug_status(
    State(state): State<SecretsServerState>,
) -> Json<DebugStatusResponse> {
    Json(state.status.debug_response().await)
}

async fn serve(port: u16, app: Router, label: &str) {
    serve_addr(format!("0.0.0.0:{}", port), app, label).await
}

async fn serve_loopback(port: u16, app: Router, label: &str) {
    serve_addr(format!("127.0.0.1:{}", port), app, label).await
}

async fn serve_addr(addr: String, app: Router, label: &str) {
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            wlog!("{}: bind {} failed: {}", label, addr, e);
            return;
        }
    };
    wlog!("{}: listening on {}", label, addr);
    if let Err(e) = axum::serve(listener, app).await {
        wlog!("{}: serve error: {}", label, e);
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Arc};

    use axum::{body::Body, http::Request};
    use tokio::sync::{RwLock, Semaphore};
    use tower::ServiceExt;
    use vss_common::AptosRpc;

    use super::super::status::{NodeStatus, PublicNodeConfig};
    use super::*;
    use crate::secrets::{LocalSecrets, SecretsProvider};
    use crate::ChainRpcConfig;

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
            solana_mainnet_beta: "https://solana-mainnet.example".to_string(),
            solana_testnet: "https://solana-testnet.example".to_string(),
            solana_devnet: "https://solana-devnet.example".to_string(),
            solana_client: reqwest::Client::new(),
        }
    }

    fn local_secrets() -> LocalSecrets {
        LocalSecrets::new(Arc::new(RwLock::new(HashMap::new())))
    }

    fn node_status() -> Arc<NodeStatus> {
        Arc::new(NodeStatus::new(PublicNodeConfig::new("handler"), Vec::new()))
    }

    fn app_state() -> AppState {
        AppState {
            provider: Arc::new(SecretsProvider::Local(local_secrets())),
            chain_rpc: Arc::new(chain_rpc_config()),
            concurrency: Arc::new(Semaphore::new(1)),
            pke_dk_bytes: Arc::new(Vec::new()),
            status: node_status(),
            reconstructor_pk: None,
            ace_addr: None,
            chain_id: None,
        }
    }

    fn secrets_state() -> SecretsServerState {
        SecretsServerState {
            local: local_secrets(),
            status: node_status(),
        }
    }

    async fn get_status(app: Router, path: &str) -> StatusCode {
        app.oneshot(
            Request::builder()
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
    }

    #[tokio::test]
    async fn public_user_router_does_not_expose_debug_status() {
        assert_eq!(
            get_status(user_router(app_state()), "/debug/status").await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn public_secrets_router_does_not_expose_debug_status() {
        assert_eq!(
            get_status(secrets_router(secrets_state()), "/debug/status").await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn user_admin_router_exposes_debug_status() {
        assert_eq!(
            get_status(user_admin_router(app_state()), "/debug/status").await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn secrets_admin_router_exposes_debug_status() {
        assert_eq!(
            get_status(secrets_admin_router(secrets_state()), "/debug/status").await,
            StatusCode::OK
        );
    }

    /// `/secrets` lists a PQ share by digest; `/secrets/pq-share/<kid>/<epoch_change>` serves its
    /// bytes, which the handler side checks against the listing (wire-formats §11.9).
    #[tokio::test]
    async fn pq_share_listing_and_body_route() {
        use crate::secrets::{pq_share_entry_from_body, pq_share_url, PqShareEntry};

        let (_, shares) = pilvi::deal_from_seed(b"serve-test", 4, 2).unwrap();
        let share = pilvi::deserialize_share(&pilvi::serialize_share(&shares[2])).unwrap();
        let state = secrets_state();
        let kid = format!("0x{}", "ab".repeat(32));
        state
            .local
            .pq_shares
            .write()
            .await
            .insert((kid.clone(), [5u8; 32]), PqShareEntry::new(share, 16));
        let app = secrets_router(state);

        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/secrets").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let wire: SecretsSnapshotWire = serde_json::from_slice(&body).unwrap();
        let SecretsSnapshotWire::V1 { pq_shares, .. } = wire;
        assert_eq!(pq_shares.len(), 1);
        let listed = &pq_shares[0];
        assert_eq!((listed.epoch_change, listed.slot, listed.expected_usage), ([5u8; 32], 2, 16));

        let url = pq_share_url("http://maintainer/secrets", &kid, &[5u8; 32]);
        assert!(url.ends_with(&format!("/0x{}", "05".repeat(32))), "{url}");
        let path = url.strip_prefix("http://maintainer").unwrap();
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body.len(), pilvi::SHARE_LEN);
        let digest: [u8; 32] = hex::decode(listed.sha3_256.trim_start_matches("0x"))
            .unwrap()
            .try_into()
            .unwrap();
        let entry = pq_share_entry_from_body(&body, listed, &digest).unwrap();
        assert_eq!(entry.slot(), 2);
        let mut tampered = body.to_vec();
        tampered[100] ^= 1;
        assert!(pq_share_entry_from_body(&tampered, listed, &digest).is_err());

        let missing = path.replace(&"05".repeat(32), &"06".repeat(32));
        assert_eq!(get_status(app.clone(), &missing).await, StatusCode::NOT_FOUND);
        let malformed = path.replace(&format!("0x{}", "05".repeat(32)), "5");
        assert_eq!(get_status(app, &malformed).await, StatusCode::NOT_FOUND);
    }
}
