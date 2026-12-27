// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use tower_http::cors::CorsLayer;

use super::request::handle_request;
use super::status::{DebugStatusResponse, PublicStatusResponse};
use super::state::{AppState, PullServerState};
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
pub async fn run_pull_server(port: u16, state: PullServerState, pq: Option<Router>) {
    serve(port, with_extra(pull_router(state), pq), "http-server (pull)").await;
}

pub async fn run_pull_admin_server(port: u16, state: PullServerState) {
    serve_loopback(port, pull_admin_router(state), "http-server (pull-admin)").await;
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

fn pull_router(state: PullServerState) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/status", get(handle_pull_status))
        .with_state(state)
}

fn pull_admin_router(state: PullServerState) -> Router {
    Router::new()
        .route("/debug/status", get(handle_pull_debug_status))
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

async fn handle_pull_status(State(state): State<PullServerState>) -> Json<PublicStatusResponse> {
    Json(state.status.public_response())
}

async fn handle_pull_debug_status(State(state): State<PullServerState>) -> Json<DebugStatusResponse> {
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
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    use super::super::tests::{app_state, pull_state};
    use super::*;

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
    async fn public_pull_router_does_not_expose_debug_status() {
        assert_eq!(
            get_status(pull_router(pull_state()), "/debug/status").await,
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
    async fn pull_admin_router_exposes_debug_status() {
        assert_eq!(
            get_status(pull_admin_router(pull_state()), "/debug/status").await,
            StatusCode::OK
        );
    }
}
