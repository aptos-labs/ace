// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The maintainer's data server: the one HTTP server of a process that serves what the maintainer's
//! protocols have for the other nodes (and its own health and status). It is the node's **peer
//! endpoint** (`ace_core::worker_config`), apart from the user-request server (`http_server`).
//!
//! One API: [`serve`]`(port, path, handler)`. The first call starts the server on `port` (one per
//! process: a later call with another port is an error); every call lets `GET path` be answered
//! by `handler` for the next [`SERVE_TTL`]. Whoever has something to serve calls it again before
//! that, every iteration; what nobody asks to serve any more stops being served. Nothing is
//! unregistered.
//!
//! Anyone may ask for anything: what a response holds is encrypted to the one who needs it (a
//! dealing), signed by its sender and checked by the asker (an aggregate share), or public (the
//! reconstructed value).
//!
//! Status codes: 200 the item (`application/octet-stream`); 503 not ready, or not served (retry);
//! 410 will never be served (session over, withheld: stop asking); 400 not for this node; 500
//! local failure (retry).

use crate::wlog;
use anyhow::{bail, Context, Result};
use axum::{
    extract::State,
    http::{header, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Router,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::OnceCell;

/// How long an item is served after the last [`serve`] of its path.
pub const SERVE_TTL: Duration = Duration::from_secs(30);

/// Why an item was not served.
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

pub type ServeResult = std::result::Result<Vec<u8>, ServeError>;

pub fn not_ready(e: impl std::fmt::Display) -> ServeError {
    ServeError::NotReady(e.to_string())
}

pub fn gone(e: impl std::fmt::Display) -> ServeError {
    ServeError::Gone(e.to_string())
}

pub fn internal(e: anyhow::Error) -> ServeError {
    ServeError::Internal(format!("{e:#}"))
}

/// Answers `GET` of one path.
#[async_trait::async_trait]
pub trait Handler: Send + Sync {
    async fn handle(&self) -> ServeResult;
}

/// Let `GET path` be answered by `handler` for the next [`SERVE_TTL`], starting the process's
/// server on `port` if this is the first call (module docs).
pub async fn serve(port: u16, path: &str, handler: Arc<dyn Handler>) -> Result<()> {
    server_on(port).await?.serve(path, handler);
    Ok(())
}

/// [`serve`] everything that is being served for another TTL. For a process whose duties are done
/// but which serves peers until it is stopped.
pub fn renew_all() {
    if let Some(server) = SERVER.lock().unwrap().as_ref() {
        server.renew_all();
    }
}

struct Server {
    port: u16,
    ttl: Duration,
    items: Mutex<HashMap<String, (Arc<dyn Handler>, Instant)>>,
    listening: OnceCell<()>,
}

static SERVER: Mutex<Option<Arc<Server>>> = Mutex::new(None);

/// The process's server, started on `port`.
async fn server_on(port: u16) -> Result<Arc<Server>> {
    let server = {
        let mut slot = SERVER.lock().unwrap();
        match slot.as_ref() {
            Some(s) if s.port != port => bail!("the maintainer data server of this process is on port {}, not {port}", s.port),
            Some(s) => s.clone(),
            None => {
                let s = Arc::new(Server::new(port, SERVE_TTL));
                *slot = Some(s.clone());
                s
            }
        }
    };
    server.listen().await?;
    Ok(server)
}

impl Server {
    fn new(port: u16, ttl: Duration) -> Self {
        Server { port, ttl, items: Mutex::new(HashMap::new()), listening: OnceCell::new() }
    }

    fn serve(&self, path: &str, handler: Arc<dyn Handler>) {
        self.items.lock().unwrap().insert(path.to_string(), (handler, Instant::now() + self.ttl));
    }

    fn renew_all(&self) {
        let until = Instant::now() + self.ttl;
        for (_, expires) in self.items.lock().unwrap().values_mut() {
            *expires = until;
        }
    }

    /// The handler of `path`, if it is being served.
    fn lookup(&self, path: &str) -> Option<Arc<dyn Handler>> {
        let mut items = self.items.lock().unwrap();
        items.retain(|_, (_, until)| *until > Instant::now());
        items.get(path).map(|(h, _)| h.clone())
    }

    async fn answer(&self, path: &str) -> ServeResult {
        match self.lookup(path) {
            Some(h) => h.handle().await,
            None => Err(not_ready("this node is not serving that yet")),
        }
    }

    /// Bind the port, once; later calls find it listening.
    async fn listen(self: &Arc<Self>) -> Result<()> {
        let me = self.clone();
        self.listening
            .get_or_try_init(|| async move {
                let listener =
                    tokio::net::TcpListener::bind(("0.0.0.0", me.port)).await.with_context(|| format!("bind port {}", me.port))?;
                let port = me.port;
                let app = router(me);
                tokio::spawn(async move {
                    if let Err(e) = axum::serve(listener, app).await {
                        wlog!("maintainer data server stopped: {e}");
                    }
                });
                wlog!("maintainer data server: listening on port {port}");
                Ok::<(), anyhow::Error>(())
            })
            .await
            .map(|_| ())
    }
}

fn router(server: Arc<Server>) -> Router {
    Router::new().fallback(handle_get).with_state(server)
}

async fn handle_get(State(server): State<Arc<Server>>, method: Method, uri: Uri) -> Response {
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    match server.answer(uri.path()).await {
        Ok(body) => (StatusCode::OK, [(header::CONTENT_TYPE, "application/octet-stream")], body).into_response(),
        Err(e) => (e.status(), e.to_string()).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use tower::ServiceExt;

    struct Item(&'static [u8]);

    #[async_trait::async_trait]
    impl Handler for Item {
        async fn handle(&self) -> ServeResult {
            Ok(self.0.to_vec())
        }
    }

    struct Failing(fn() -> ServeError);

    #[async_trait::async_trait]
    impl Handler for Failing {
        async fn handle(&self) -> ServeResult {
            Err((self.0)())
        }
    }

    async fn get(server: &Arc<Server>, path: &str) -> (StatusCode, Vec<u8>) {
        let r = router(server.clone()).oneshot(Request::get(path).body(axum::body::Body::empty()).unwrap()).await.unwrap();
        let status = r.status();
        (status, axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap().to_vec())
    }

    #[tokio::test]
    async fn a_path_is_answered_by_its_handler_and_outcomes_map_to_status() {
        let server = Arc::new(Server::new(0, SERVE_TTL));
        server.serve("/recons/a/reconstructed", Arc::new(Item(b"value")));
        server.serve("/later", Arc::new(Failing(|| ServeError::NotReady("x".into()))));
        server.serve("/never", Arc::new(Failing(|| ServeError::Gone("x".into()))));
        server.serve("/bad", Arc::new(Failing(|| ServeError::Rejected("x".into()))));
        assert_eq!(get(&server, "/recons/a/reconstructed").await, (StatusCode::OK, b"value".to_vec()));
        assert_eq!(get(&server, "/later").await.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(get(&server, "/never").await.0, StatusCode::GONE);
        assert_eq!(get(&server, "/bad").await.0, StatusCode::BAD_REQUEST);
        assert_eq!(get(&server, "/recons/b/reconstructed").await.0, StatusCode::SERVICE_UNAVAILABLE, "not served");
        let post = router(server).oneshot(Request::post("/later").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    /// A path is served while its owner keeps serving it, and stops being served when it does not.
    #[tokio::test]
    async fn a_path_nobody_serves_again_stops_being_served() {
        let server = Arc::new(Server::new(0, Duration::from_millis(300)));
        server.serve("/kept", Arc::new(Item(b"k")));
        server.serve("/lapsed", Arc::new(Item(b"l")));
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            server.serve("/kept", Arc::new(Item(b"k")));
        }
        assert_eq!(get(&server, "/kept").await.0, StatusCode::OK);
        assert_eq!(get(&server, "/lapsed").await.0, StatusCode::SERVICE_UNAVAILABLE);
        server.serve("/lapsed", Arc::new(Item(b"l")));
        assert_eq!(get(&server, "/lapsed").await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn renew_all_keeps_every_path() {
        let server = Arc::new(Server::new(0, Duration::from_millis(300)));
        server.serve("/a", Arc::new(Item(b"a")));
        server.serve("/b", Arc::new(Item(b"b")));
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            server.renew_all();
        }
        assert_eq!(get(&server, "/a").await.0, StatusCode::OK);
        assert_eq!(get(&server, "/b").await.0, StatusCode::OK);
    }
}
