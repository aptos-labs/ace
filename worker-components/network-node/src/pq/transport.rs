// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Point-to-point transport for PQ messages.
//!
//! **Outbound.** [`PqTransport::deliver`] makes one attempt; `Ok(())` means the recipient
//! answered 200, i.e. it verified the message **and durably stored it**. Retries with
//! exponential backoff are scheduled by the caller ([`Backoff`]), so a slow peer never blocks
//! the maintainer loop.
//!
//! **Inbound.** `POST /pq/v1/dealing` and `POST /pq/v1/opening` with a BCS body.
//! - monolith: served on the user port and handled in-process;
//! - maintainer: served on the secrets port and handled in-process;
//! - handler: served on the user port and **forwarded** to the maintainer, which is the only
//!   state-store writer. Handlers stay stateless.
//!
//! Status codes: 200 stored; 400 rejected (malformed, wrong digest, bad signature, failed
//! verification); 503 not ready (e.g. the session is not visible on our fullnode yet, retry);
//! 500 internal error (e.g. state store unavailable, retry).

use super::chain::PqChain;
use super::types::Addr;
use super::wire::MsgKind;
use anyhow::{anyhow, Result};
use axum::{body::Bytes, extract::State, http::StatusCode, routing::post, Router};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Largest accepted inbound body. A dealing is ≈ 0.5 MB of ciphertext plus z (≈ 70–133 KB at
/// t = 7 with the real backend).
pub const MAX_INBOUND_BYTES: usize = 4 * 1024 * 1024;

#[async_trait::async_trait]
pub trait PqTransport: Send + Sync {
    /// One delivery attempt. `Ok` = the recipient durably stored the message.
    async fn deliver(&self, to: &Addr, kind: MsgKind, body: Vec<u8>) -> Result<()>;
}

/// Why an inbound message was not stored.
#[derive(Debug)]
pub enum InboundError {
    /// Retry later (e.g. chain state not visible yet).
    NotReady(String),
    /// Will never be accepted.
    Rejected(String),
    /// Local failure (e.g. state store write failed).
    Internal(String),
}

impl std::fmt::Display for InboundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InboundError::NotReady(m) => write!(f, "not ready: {m}"),
            InboundError::Rejected(m) => write!(f, "rejected: {m}"),
            InboundError::Internal(m) => write!(f, "internal: {m}"),
        }
    }
}

impl InboundError {
    fn status(&self) -> StatusCode {
        match self {
            InboundError::NotReady(_) => StatusCode::SERVICE_UNAVAILABLE,
            InboundError::Rejected(_) => StatusCode::BAD_REQUEST,
            InboundError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// Verifies and stores inbound messages. Implemented by `PqNode`.
#[async_trait::async_trait]
pub trait PqInbound: Send + Sync {
    async fn handle_inbound(&self, kind: MsgKind, body: &[u8]) -> Result<(), InboundError>;
}

// ── HTTP outbound ────────────────────────────────────────────────────────────

const ENDPOINT_CACHE_TTL: Duration = Duration::from_secs(60);

/// POSTs to the recipient's registered `worker_config` endpoint.
pub struct HttpTransport {
    chain: Arc<dyn PqChain>,
    client: reqwest::Client,
    endpoints: Mutex<HashMap<Addr, (String, Instant)>>,
}

impl HttpTransport {
    pub fn new(chain: Arc<dyn PqChain>) -> Self {
        HttpTransport {
            chain,
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .expect("reqwest client"),
            endpoints: Mutex::new(HashMap::new()),
        }
    }

    async fn endpoint(&self, to: &Addr) -> Result<String> {
        if let Some((e, at)) = self.endpoints.lock().unwrap().get(to) {
            if at.elapsed() < ENDPOINT_CACHE_TTL {
                return Ok(e.clone());
            }
        }
        let e = self
            .chain
            .endpoint(to)
            .await?
            .ok_or_else(|| anyhow!("recipient has no registered endpoint"))?;
        self.endpoints.lock().unwrap().insert(*to, (e.clone(), Instant::now()));
        Ok(e)
    }
}

#[async_trait::async_trait]
impl PqTransport for HttpTransport {
    async fn deliver(&self, to: &Addr, kind: MsgKind, body: Vec<u8>) -> Result<()> {
        let url = format!("{}{}", self.endpoint(to).await?.trim_end_matches('/'), kind.path());
        let resp = self
            .client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(body)
            .send()
            .await
            .map_err(|e| anyhow!("POST {url}: {e}"))?;
        let status = resp.status();
        if status == reqwest::StatusCode::OK {
            return Ok(());
        }
        let text = resp.text().await.unwrap_or_default();
        Err(anyhow!("POST {url}: {status}: {}", text.chars().take(200).collect::<String>()))
    }
}

// ── Retry scheduling ─────────────────────────────────────────────────────────

/// Exponential backoff schedule for outbound deliveries.
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    pub initial: Duration,
    pub max: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy { initial: Duration::from_secs(1), max: Duration::from_secs(30) }
    }
}

/// Per-message delivery bookkeeping (in memory; after a restart everything not yet confirmed is
/// simply re-sent, and recipients answer idempotently).
///
/// A message is identified by `(kind, session, slot)`, where `slot` is the recipient's global
/// position for a dealing and the recipient's new-committee index for a masked opening (an
/// address can hold two positions in a dual session).
#[derive(Default)]
pub struct Backoff {
    entries: Mutex<HashMap<(MsgKind, Addr, u64), BackoffEntry>>,
}

#[derive(Clone, Copy)]
struct BackoffEntry {
    delivered: bool,
    failures: u32,
    next: Instant,
}

impl Backoff {
    /// Whether `(kind, session, slot)` should be attempted now.
    pub fn due(&self, kind: MsgKind, session: &Addr, slot: u64) -> bool {
        match self.entries.lock().unwrap().get(&(kind, *session, slot)) {
            None => true,
            Some(e) => !e.delivered && Instant::now() >= e.next,
        }
    }

    pub fn delivered(&self, kind: MsgKind, session: &Addr, slot: u64) -> bool {
        self.entries
            .lock()
            .unwrap()
            .get(&(kind, *session, slot))
            .map(|e| e.delivered)
            .unwrap_or(false)
    }

    pub fn record(&self, kind: MsgKind, session: &Addr, slot: u64, ok: bool, policy: &RetryPolicy) {
        let mut m = self.entries.lock().unwrap();
        let e = m.entry((kind, *session, slot)).or_insert(BackoffEntry {
            delivered: false,
            failures: 0,
            next: Instant::now(),
        });
        if ok {
            e.delivered = true;
        } else {
            e.failures = e.failures.saturating_add(1);
            let exp = policy.initial.saturating_mul(1u32 << e.failures.min(16).saturating_sub(1));
            e.next = Instant::now() + exp.min(policy.max);
        }
    }

    /// Forget a finished session.
    pub fn forget_session(&self, session: &Addr) {
        self.entries.lock().unwrap().retain(|(_, s, _), _| s != session);
    }
}

// ── HTTP inbound ─────────────────────────────────────────────────────────────

/// Where inbound PQ messages go.
#[derive(Clone)]
pub enum PqInboundTarget {
    /// Verify and store in this process (monolith / maintainer).
    Local(Arc<dyn PqInbound>),
    /// Forward to the maintainer (handler mode). `base` is the maintainer's base URL.
    Proxy { base: String, client: reqwest::Client },
}

impl PqInboundTarget {
    /// Handler mode: derive the maintainer base URL from its `/secrets` URL.
    pub fn proxy_from_secrets_url(maintainer_url: &str) -> Self {
        let trimmed = maintainer_url.trim_end_matches('/');
        let base = trimmed.strip_suffix("/secrets").unwrap_or(trimmed).to_string();
        PqInboundTarget::Proxy {
            base,
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(60))
                .build()
                .expect("reqwest client"),
        }
    }
}

/// Routes `POST /pq/v1/dealing` and `POST /pq/v1/opening`.
pub fn pq_router(target: PqInboundTarget) -> Router {
    Router::new()
        .route(MsgKind::Dealing.path(), post(handle_dealing))
        .route(MsgKind::Opening.path(), post(handle_opening))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_INBOUND_BYTES))
        .with_state(target)
}

async fn handle_dealing(State(t): State<PqInboundTarget>, body: Bytes) -> (StatusCode, String) {
    dispatch(t, MsgKind::Dealing, body).await
}

async fn handle_opening(State(t): State<PqInboundTarget>, body: Bytes) -> (StatusCode, String) {
    dispatch(t, MsgKind::Opening, body).await
}

async fn dispatch(t: PqInboundTarget, kind: MsgKind, body: Bytes) -> (StatusCode, String) {
    match t {
        PqInboundTarget::Local(inbox) => match inbox.handle_inbound(kind, &body).await {
            Ok(()) => (StatusCode::OK, "stored".to_string()),
            Err(e) => (e.status(), e.to_string()),
        },
        PqInboundTarget::Proxy { base, client } => {
            let url = format!("{}{}", base, kind.path());
            match client
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(body)
                .send()
                .await
            {
                Ok(r) => {
                    let status = StatusCode::from_u16(r.status().as_u16())
                        .unwrap_or(StatusCode::BAD_GATEWAY);
                    (status, r.text().await.unwrap_or_default())
                }
                Err(e) => (StatusCode::BAD_GATEWAY, format!("maintainer unreachable: {e}")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use tower::ServiceExt;

    struct Recorder;

    #[async_trait::async_trait]
    impl PqInbound for Recorder {
        async fn handle_inbound(&self, kind: MsgKind, body: &[u8]) -> Result<(), InboundError> {
            match (kind, body) {
                (MsgKind::Dealing, b"ok") => Ok(()),
                (MsgKind::Opening, b"later") => Err(InboundError::NotReady("x".into())),
                _ => Err(InboundError::Rejected("bad".into())),
            }
        }
    }

    async fn post(router: Router, path: &str, body: &'static [u8]) -> StatusCode {
        router
            .oneshot(Request::post(path).body(axum::body::Body::from(body)).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn local_routes_map_outcomes_to_status() {
        let r = pq_router(PqInboundTarget::Local(Arc::new(Recorder)));
        assert_eq!(post(r.clone(), "/pq/v1/dealing", b"ok").await, StatusCode::OK);
        assert_eq!(post(r.clone(), "/pq/v1/dealing", b"no").await, StatusCode::BAD_REQUEST);
        assert_eq!(post(r.clone(), "/pq/v1/opening", b"later").await, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(post(r, "/pq/v1/other", b"ok").await, StatusCode::NOT_FOUND);
    }

    #[test]
    fn proxy_base_from_secrets_url() {
        for (u, want) in [
            ("http://m:9000/secrets", "http://m:9000"),
            ("http://m:9000/secrets/", "http://m:9000"),
            ("http://m:9000", "http://m:9000"),
        ] {
            match PqInboundTarget::proxy_from_secrets_url(u) {
                PqInboundTarget::Proxy { base, .. } => assert_eq!(base, want),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn backoff_schedule() {
        let b = Backoff::default();
        let p = RetryPolicy { initial: Duration::from_secs(10), max: Duration::from_secs(60) };
        let (s, to) = ([1u8; 32], 2u64);
        assert!(b.due(MsgKind::Dealing, &s, to));
        b.record(MsgKind::Dealing, &s, to, false, &p);
        assert!(!b.due(MsgKind::Dealing, &s, to)); // backing off
        assert!(b.due(MsgKind::Opening, &s, to)); // independent key
        assert!(b.due(MsgKind::Dealing, &s, to + 1)); // other slot
        b.record(MsgKind::Dealing, &s, to, true, &p);
        assert!(b.delivered(MsgKind::Dealing, &s, to));
        assert!(!b.due(MsgKind::Dealing, &s, to)); // done
        b.forget_session(&s);
        assert!(b.due(MsgKind::Dealing, &s, to));
        let zero = RetryPolicy { initial: Duration::ZERO, max: Duration::ZERO };
        b.record(MsgKind::Dealing, &s, to, false, &zero);
        assert!(b.due(MsgKind::Dealing, &s, to));
    }
}
