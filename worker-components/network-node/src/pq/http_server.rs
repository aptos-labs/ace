// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The pull server (protocols.md §6.6, wire-formats §5.8): `POST /pq/v1/fetch` with a BCS
//! [`PullRequest`] of at most [`MAX_REQUEST_BYTES`]; nothing larger is accepted. There is one per
//! process: a protocol that serves items calls [`init_or_get`] (with the port it was configured
//! with), registers a [`PullHandler`] for what it serves, and calls [`HttpServer::start_handling`].
//! Protocols that serve nothing never touch it. A request for an item nobody registered is
//! "not ready" (the requester retries).
//!
//! Anyone may ask for anything: what a response holds is encrypted to the one who needs it (a
//! dealing), signed by its sender and checked by the asker (an aggregate share), or public (the
//! reconstructed value).
//!
//! - monolith: served on the user port and answered in-process;
//! - maintainer: served on the secrets port and answered in-process;
//! - handler: served on the user port and **forwarded** to the maintainer, which holds the seeds
//!   and shares. Handlers stay stateless.
//!
//! Status codes: 200 the item (`application/octet-stream`); 400 malformed; 503 not ready (retry);
//! 410 will never be served (session over, withheld: stop asking); 500 local failure (retry).

use super::types::Addr;
use super::wire::{self, MsgKind, PullRequest, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, PULL_PATH};
use crate::wlog;
use anyhow::{bail, Context, Result};
use axum::{
    body::Bytes,
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::OnceCell;

/// How long an item is served without its owner asking to keep serving it ([`HttpServer::renew`]).
pub const SERVE_TTL: Duration = Duration::from_secs(30);

/// Why a pull was not served (server side).
#[derive(Debug)]
pub enum ServeError {
    /// Malformed, or not for this node (400).
    Rejected(String),
    /// Not available yet, or busy: retry (503).
    NotReady(String),
    /// Will never be served (410).
    Gone(String),
    /// Local failure, e.g. state store unavailable: retry (500).
    Internal(String),
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServeError::Rejected(m) => write!(f, "rejected: {m}"),
            ServeError::NotReady(m) => write!(f, "not ready: {m}"),
            ServeError::Gone(m) => write!(f, "gone: {m}"),
            ServeError::Internal(m) => write!(f, "internal: {m}"),
        }
    }
}

impl ServeError {
    pub fn status(&self) -> StatusCode {
        match self {
            ServeError::Rejected(_) => StatusCode::BAD_REQUEST,
            ServeError::NotReady(_) => StatusCode::SERVICE_UNAVAILABLE,
            ServeError::Gone(_) => StatusCode::GONE,
            ServeError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

}

/// Answers pull requests. Implemented by [`HttpServer`].
#[async_trait::async_trait]
pub trait PqServe: Send + Sync {
    /// `request`: the BCS `PullRequest`. Returns the item.
    async fn serve(&self, request: &[u8]) -> Result<Vec<u8>, ServeError>;
}

pub type ServeResult = std::result::Result<Vec<u8>, ServeError>;

pub fn rejected(e: impl std::fmt::Display) -> ServeError {
    ServeError::Rejected(e.to_string())
}

pub fn not_ready(e: impl std::fmt::Display) -> ServeError {
    ServeError::NotReady(e.to_string())
}

pub fn gone(e: impl std::fmt::Display) -> ServeError {
    ServeError::Gone(e.to_string())
}

pub fn internal(e: anyhow::Error) -> ServeError {
    ServeError::Internal(format!("{e:#}"))
}

/// Answers the pulls of one item.
#[async_trait::async_trait]
pub trait PullHandler: Send + Sync {
    async fn handle(&self, request: &PullRequest) -> ServeResult;
}

/// What is served, and until when (unless renewed).
type Served = HashMap<(MsgKind, Addr), (Arc<dyn PullHandler>, Instant)>;

pub struct HttpServer {
    port: Option<u16>,
    ttl: Duration,
    handlers: Mutex<Served>,
    listening: OnceCell<()>,
}

static SERVER: Mutex<Option<Arc<HttpServer>>> = Mutex::new(None);

/// The process's pull server; created on the first call. `port`: where [`HttpServer::start_handling`]
/// listens (`None`: nowhere, a process whose HTTP server mounts [`pq_router`] itself, or a call
/// that does not care). A later call naming another port is an error.
pub fn init_or_get(port: Option<u16>) -> Result<Arc<HttpServer>> {
    let mut slot = SERVER.lock().unwrap();
    if let Some(s) = slot.as_ref() {
        if port.is_some() && s.port.is_some() && port != s.port {
            bail!("the pull server of this process is on port {:?}, not {:?}", s.port, port);
        }
        return Ok(s.clone());
    }
    let s = Arc::new(HttpServer::new(port, SERVE_TTL));
    *slot = Some(s.clone());
    Ok(s)
}

impl HttpServer {
    fn new(port: Option<u16>, ttl: Duration) -> Self {
        HttpServer { port, ttl, handlers: Mutex::new(HashMap::new()), listening: OnceCell::new() }
    }

    /// Listen on the configured port, once; later calls find it listening. Nothing without a port.
    pub async fn start_handling(self: &Arc<Self>) -> Result<()> {
        let Some(port) = self.port else { return Ok(()) };
        let me = self.clone();
        self.listening
            .get_or_try_init(|| async move {
                let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await.with_context(|| format!("bind port {port}"))?;
                let app = pq_router(PqServeTarget::Local(me));
                tokio::spawn(async move {
                    if let Err(e) = axum::serve(listener, app).await {
                        wlog!("pq: pull server stopped: {e}");
                    }
                });
                wlog!("pq: serving pulls on port {port}");
                Ok::<(), anyhow::Error>(())
            })
            .await
            .map(|_| ())
    }

    /// Answer pulls of `kind` for `session` with `handler`, replacing an earlier registration.
    /// The item is served for [`SERVE_TTL`]; whoever wants it served keeps asking
    /// ([`HttpServer::renew`]), and what nobody asks for any more stops being served.
    pub fn register(&self, kind: MsgKind, session: Addr, handler: Arc<dyn PullHandler>) {
        self.handlers.lock().unwrap().insert((kind, session), (handler, Instant::now() + self.ttl));
    }

    /// Serve the item `kind` of `session` for another TTL, if it is being served.
    pub fn renew(&self, kind: MsgKind, session: &Addr) {
        if let Some((_, until)) = self.handlers.lock().unwrap().get_mut(&(kind, *session)) {
            *until = Instant::now() + self.ttl;
        }
    }

    /// [`HttpServer::renew`] everything: a process that serves until it is stopped.
    pub fn renew_all(&self) {
        let until = Instant::now() + self.ttl;
        for (_, expires) in self.handlers.lock().unwrap().values_mut() {
            *expires = until;
        }
    }
}

#[async_trait::async_trait]
impl PqServe for HttpServer {
    async fn serve(&self, body: &[u8]) -> ServeResult {
        let (kind, req) = wire::decode_pull_request(body).map_err(|e| rejected(format!("{e:#}")))?;
        let handler = {
            let mut handlers = self.handlers.lock().unwrap();
            handlers.retain(|_, (_, until)| *until > Instant::now());
            handlers.get(&(kind, req.session)).map(|(h, _)| h.clone())
        };
        match handler {
            Some(h) => h.handle(&req).await,
            None => Err(not_ready("this node is not serving that session yet")),
        }
    }
}

// ── HTTP server ──────────────────────────────────────────────────────────────

/// Who answers pull requests.
#[derive(Clone)]
pub enum PqServeTarget {
    /// Answer in this process (monolith / maintainer).
    Local(Arc<dyn PqServe>),
    /// Forward to the maintainer (handler mode). `base` is the maintainer's base URL.
    Proxy { base: String, client: reqwest::Client },
}

impl PqServeTarget {
    /// Handler mode: forward pulls to the maintainer at `maintainer_url`.
    pub fn proxy_to(maintainer_url: &str) -> Self {
        PqServeTarget::Proxy {
            base: maintainer_url.trim_end_matches('/').to_string(),
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(60))
                .build()
                .expect("reqwest client"),
        }
    }
}

/// Routes `POST /pq/v1/fetch`.
pub fn pq_router(target: PqServeTarget) -> Router {
    Router::new()
        .route(PULL_PATH, post(handle_fetch))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(target)
}

fn item(bytes: Vec<u8>) -> Response {
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response()
}

async fn handle_fetch(State(t): State<PqServeTarget>, body: Bytes) -> Response {
    match t {
        PqServeTarget::Local(server) => match server.serve(&body).await {
            Ok(b) => item(b),
            Err(e) => (e.status(), e.to_string()).into_response(),
        },
        PqServeTarget::Proxy { base, client } => {
            let url = format!("{base}{PULL_PATH}");
            let r = match client
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(body)
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => return (StatusCode::BAD_GATEWAY, format!("maintainer unreachable: {e}")).into_response(),
            };
            let status = StatusCode::from_u16(r.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            match super::pull::read_capped(r, MAX_RESPONSE_BYTES).await {
                Ok(b) if status == StatusCode::OK => item(b),
                Ok(b) => (status, b).into_response(),
                Err(e) => (StatusCode::BAD_GATEWAY, format!("maintainer response: {e}")).into_response(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use tower::ServiceExt;

    struct Responder;

    #[async_trait::async_trait]
    impl PqServe for Responder {
        async fn serve(&self, request: &[u8]) -> Result<Vec<u8>, ServeError> {
            match request {
                b"ok" => Ok(b"item".to_vec()),
                b"later" => Err(ServeError::NotReady("x".into())),
                b"never" => Err(ServeError::Gone("x".into())),
                _ => Err(ServeError::Rejected("bad".into())),
            }
        }
    }

    async fn post(router: Router, path: &str, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
        let r = router
            .oneshot(Request::post(path).body(axum::body::Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = r.status();
        let b = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        (status, b.to_vec())
    }

    #[tokio::test]
    async fn local_route_maps_outcomes_to_status() {
        let r = pq_router(PqServeTarget::Local(Arc::new(Responder)));
        assert_eq!(post(r.clone(), PULL_PATH, b"ok".to_vec()).await, (StatusCode::OK, b"item".to_vec()));
        assert_eq!(post(r.clone(), PULL_PATH, b"no".to_vec()).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(post(r.clone(), PULL_PATH, b"later".to_vec()).await.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(post(r.clone(), PULL_PATH, b"never".to_vec()).await.0, StatusCode::GONE);
        // No unsolicited large uploads: the old push routes are gone and bodies are capped.
        assert_eq!(post(r.clone(), "/pq/v1/dealing", b"ok".to_vec()).await.0, StatusCode::NOT_FOUND);
        assert_eq!(post(r.clone(), "/pq/v1/opening", b"ok".to_vec()).await.0, StatusCode::NOT_FOUND);
        assert_eq!(post(r, PULL_PATH, vec![0u8; MAX_REQUEST_BYTES + 1]).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    }

    struct Item;

    #[async_trait::async_trait]
    impl PullHandler for Item {
        async fn handle(&self, _: &PullRequest) -> ServeResult {
            Ok(b"item".to_vec())
        }
    }

    fn pull(session: Addr) -> Vec<u8> {
        bcs::to_bytes(&PullRequest::new(MsgKind::Result, session, 0)).unwrap()
    }

    /// An item is served while its owner keeps asking, and stops being served when it does not.
    #[tokio::test]
    async fn an_item_nobody_renews_stops_being_served() {
        let server = HttpServer::new(None, Duration::from_millis(300));
        let (kept, lapsed) = ([1u8; 32], [2u8; 32]);
        server.register(MsgKind::Result, kept, Arc::new(Item));
        server.register(MsgKind::Result, lapsed, Arc::new(Item));
        assert!(server.serve(&pull(lapsed)).await.is_ok());
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            server.renew(MsgKind::Result, &kept);
        }
        assert_eq!(server.serve(&pull(kept)).await.unwrap(), b"item");
        assert!(matches!(server.serve(&pull(lapsed)).await, Err(ServeError::NotReady(_))));
        // Renewing a lapsed item does not bring it back; only a new registration does.
        server.renew(MsgKind::Result, &lapsed);
        assert!(server.serve(&pull(lapsed)).await.is_err());
        server.register(MsgKind::Result, lapsed, Arc::new(Item));
        assert!(server.serve(&pull(lapsed)).await.is_ok());
    }

    #[tokio::test]
    async fn renew_all_keeps_every_item() {
        let server = HttpServer::new(None, Duration::from_millis(300));
        server.register(MsgKind::Result, [1u8; 32], Arc::new(Item));
        server.register(MsgKind::Aggregate, [2u8; 32], Arc::new(Item));
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            server.renew_all();
        }
        assert!(server.serve(&pull([1u8; 32])).await.is_ok());
    }

    #[test]
    fn proxy_base_drops_trailing_slash() {
        for (u, want) in [("http://m:9000/", "http://m:9000"), ("http://m:9000", "http://m:9000")] {
            match PqServeTarget::proxy_to(u) {
                PqServeTarget::Proxy { base, .. } => assert_eq!(base, want),
                _ => unreachable!(),
            }
        }
    }
}
