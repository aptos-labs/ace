// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Point-to-point transport for PQ messages: **recipients pull** (protocols.md §6.6).
//!
//! **Client.** [`PqTransport::fetch`] makes one attempt: it POSTs a signed pull request
//! ([`super::wire::SignedPullRequest`]) to the endpoint the responder registered with the
//! epoch-change attempt the item belongs to (`epoch_change::registrations_bcs`) and returns the
//! response body (at most [`MAX_RESPONSE_BYTES`]). The node verifies the item
//! and stores it; retries with exponential backoff are scheduled by the node ([`Backoff`]), the
//! party that knows what it is missing, so a slow peer never blocks the maintainer loop.
//!
//! **Server.** `POST /pq/v1/fetch` ([`pq_router`]) with a BCS request body of at most
//! [`MAX_REQUEST_BYTES`]; nothing larger is accepted.
//! - monolith: served on the user port and answered in-process;
//! - maintainer: served on the secrets port and answered in-process;
//! - handler: served on the user port and **forwarded** to the maintainer, which holds the
//!   seeds and shares. Handlers stay stateless.
//!
//! Status codes: 200 the item (BCS, `application/octet-stream`); 400 malformed or not for this
//! node; 403 bad signature, or the requester does not hold that position; 429 rate limited;
//! 503 not ready or busy (retry); 410 will never be served (session over, opening withheld, old
//! share erased: stop asking); 500 local failure (retry).

use super::chain::PqChain;
use super::types::Addr;
pub use super::wire::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, PULL_PATH};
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

/// Why a pull failed (client side).
#[derive(Debug)]
pub enum FetchError {
    /// The responder will never serve this item (HTTP 410): stop asking.
    Gone(String),
    /// Anything else: retry with backoff.
    Retry(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchError::Gone(m) => write!(f, "gone: {m}"),
            FetchError::Retry(m) => write!(f, "{m}"),
        }
    }
}

#[async_trait::async_trait]
pub trait PqTransport: Send + Sync {
    /// One pull attempt: send the BCS `SignedPullRequest` to `from`, at the endpoint it
    /// registered with attempt `epoch_change`, and return the response body.
    async fn fetch(&self, from: &Addr, epoch_change: &Addr, request: Vec<u8>) -> Result<Vec<u8>, FetchError>;
}

/// Why a pull was not served (server side).
#[derive(Debug)]
pub enum ServeError {
    /// Malformed, or not for this node (400).
    Rejected(String),
    /// Bad signature, or the requester does not hold that position (403).
    Forbidden(String),
    /// Too many requests from this requester (429).
    RateLimited,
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
            ServeError::Forbidden(m) => write!(f, "forbidden: {m}"),
            ServeError::RateLimited => write!(f, "rate limited"),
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
            ServeError::Forbidden(_) => StatusCode::FORBIDDEN,
            ServeError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            ServeError::NotReady(_) => StatusCode::SERVICE_UNAVAILABLE,
            ServeError::Gone(_) => StatusCode::GONE,
            ServeError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// How the requester sees it.
    pub fn into_fetch_error(self) -> FetchError {
        match self {
            ServeError::Gone(m) => FetchError::Gone(m),
            e => FetchError::Retry(e.to_string()),
        }
    }
}

/// Answers pull requests. Implemented by `NodeContext`.
#[async_trait::async_trait]
pub trait PqServe: Send + Sync {
    /// `request`: the BCS `SignedPullRequest`. Returns the BCS item.
    async fn serve(&self, request: &[u8]) -> Result<Vec<u8>, ServeError>;
}

// ── HTTP client ──────────────────────────────────────────────────────────────

const ENDPOINT_CACHE_TTL: Duration = Duration::from_secs(60);

/// Read a response body, refusing more than `max` bytes.
async fn read_capped(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    if resp.content_length().is_some_and(|l| l > max as u64) {
        return Err(format!("response larger than {max} bytes"));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("read body: {e}"))? {
        if out.len() + chunk.len() > max {
            return Err(format!("response larger than {max} bytes"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Pulls from the endpoint the responder registered with the attempt.
pub struct HttpTransport {
    chain: Arc<dyn PqChain>,
    client: reqwest::Client,
    /// (epoch change, node) → its registered endpoint, read at most once per
    /// [`ENDPOINT_CACHE_TTL`] per epoch change.
    endpoints: Mutex<HashMap<(Addr, Addr), (String, Instant)>>,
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

    /// The endpoint `of` registered with attempt `ec`. One read fills the cache for every
    /// registered holder of the attempt.
    async fn endpoint(&self, of: &Addr, ec: &Addr) -> Result<String, FetchError> {
        if let Some((e, at)) = self.endpoints.lock().unwrap().get(&(*ec, *of)) {
            if at.elapsed() < ENDPOINT_CACHE_TTL {
                return Ok(e.clone());
            }
        }
        let regs = self
            .chain
            .registrations(ec)
            .await
            .map_err(|e| FetchError::Retry(format!("registrations lookup: {e:#}")))?;
        let now = Instant::now();
        let mut cache = self.endpoints.lock().unwrap();
        for (holder, reg) in &regs {
            if let Some(reg) = reg {
                cache.insert((*ec, *holder), (reg.endpoint.clone(), now));
            }
        }
        cache
            .get(&(*ec, *of))
            .map(|(e, _)| e.clone())
            .ok_or_else(|| FetchError::Retry("responder did not register with this epoch change".into()))
    }
}

#[async_trait::async_trait]
impl PqTransport for HttpTransport {
    async fn fetch(&self, from: &Addr, epoch_change: &Addr, request: Vec<u8>) -> Result<Vec<u8>, FetchError> {
        let url = format!("{}{}", self.endpoint(from, epoch_change).await?.trim_end_matches('/'), PULL_PATH);
        let resp = self
            .client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(request)
            .send()
            .await
            .map_err(|e| FetchError::Retry(format!("POST {url}: {e}")))?;
        let status = resp.status();
        if status == reqwest::StatusCode::OK {
            return read_capped(resp, MAX_RESPONSE_BYTES).await.map_err(|e| FetchError::Retry(format!("POST {url}: {e}")));
        }
        let text: String = read_capped(resp, 1024)
            .await
            .map(|b| String::from_utf8_lossy(&b).chars().take(200).collect())
            .unwrap_or_default();
        let msg = format!("POST {url}: {status}: {text}");
        if status == reqwest::StatusCode::GONE {
            Err(FetchError::Gone(msg))
        } else {
            Err(FetchError::Retry(msg))
        }
    }
}

// ── Retry scheduling (client) ────────────────────────────────────────────────

/// Exponential backoff schedule for pulls of one item.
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

/// Per-item pull bookkeeping (in memory; after a restart everything still missing is simply
/// pulled again, and responders answer idempotently).
///
/// An item is identified by `(kind, session, slot)`: for a dealing, the VSS session and this
/// node's global position in it (an address can hold two positions in a dual session); for a
/// masked opening, the DKR session and the old holder's index.
#[derive(Default)]
pub struct Backoff {
    entries: Mutex<HashMap<(super::wire::MsgKind, Addr, u64), BackoffEntry>>,
}

#[derive(Clone, Copy)]
struct BackoffEntry {
    /// Fetched, or the responder said it never will serve it.
    finished: bool,
    failures: u32,
    next: Instant,
}

impl Backoff {
    /// Whether `(kind, session, slot)` should be pulled now.
    pub fn due(&self, kind: super::wire::MsgKind, session: &Addr, slot: u64) -> bool {
        match self.entries.lock().unwrap().get(&(kind, *session, slot)) {
            None => true,
            Some(e) => !e.finished && Instant::now() >= e.next,
        }
    }

    /// Record one attempt; `ok` = fetched and stored.
    pub fn record(&self, kind: super::wire::MsgKind, session: &Addr, slot: u64, ok: bool, policy: &RetryPolicy) {
        let mut m = self.entries.lock().unwrap();
        let e = m.entry((kind, *session, slot)).or_insert(BackoffEntry {
            finished: false,
            failures: 0,
            next: Instant::now(),
        });
        if ok {
            e.finished = true;
        } else {
            e.failures = e.failures.saturating_add(1);
            let exp = policy.initial.saturating_mul(1u32 << e.failures.min(16).saturating_sub(1));
            e.next = Instant::now() + exp.min(policy.max);
        }
    }

    /// The responder will never serve this item: stop pulling it.
    pub fn give_up(&self, kind: super::wire::MsgKind, session: &Addr, slot: u64) {
        let mut m = self.entries.lock().unwrap();
        let e = m.entry((kind, *session, slot)).or_insert(BackoffEntry {
            finished: true,
            failures: 0,
            next: Instant::now(),
        });
        e.finished = true;
    }

    /// Forget a finished session.
    pub fn forget_session(&self, session: &Addr) {
        self.entries.lock().unwrap().retain(|(_, s, _), _| s != session);
    }
}

// ── Rate limiting (server) ───────────────────────────────────────────────────

/// Token bucket per requester: `burst` requests at once, refilled at `per_sec`.
#[derive(Clone, Copy, Debug)]
pub struct RateLimit {
    pub burst: u32,
    pub per_sec: u32,
}

impl Default for RateLimit {
    /// A requester needs one pull per VSS position and DKR it is missing, plus backed-off retries
    /// (≈ 3 per PQ secret per responder in a transition).
    fn default() -> Self {
        RateLimit { burst: 120, per_sec: 4 }
    }
}

/// Requester → (tokens, last refill). Entries are only created for requesters whose signature
/// verified; the map is pruned of full buckets when it grows.
pub struct RateLimiter {
    limit: RateLimit,
    buckets: Mutex<HashMap<Addr, (f64, Instant)>>,
}

const RATE_LIMITER_MAX_ENTRIES: usize = 4096;

impl RateLimiter {
    pub fn new(limit: RateLimit) -> Self {
        RateLimiter { limit, buckets: Mutex::new(HashMap::new()) }
    }

    /// Take one token for `who`; `false` = over the limit.
    pub fn allow(&self, who: &Addr) -> bool {
        let now = Instant::now();
        let burst = self.limit.burst as f64;
        let refill = |tokens: f64, at: Instant| (tokens + now.duration_since(at).as_secs_f64() * self.limit.per_sec as f64).min(burst);
        let mut m = self.buckets.lock().unwrap();
        if m.len() >= RATE_LIMITER_MAX_ENTRIES && !m.contains_key(who) {
            m.retain(|_, (t, at)| refill(*t, *at) < burst);
        }
        let (tokens, at) = m.entry(*who).or_insert((burst, now));
        let t = refill(*tokens, *at);
        *at = now;
        if t >= 1.0 {
            *tokens = t - 1.0;
            true
        } else {
            *tokens = t;
            false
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
    /// Handler mode: derive the maintainer base URL from its `/secrets` URL.
    pub fn proxy_from_secrets_url(maintainer_url: &str) -> Self {
        let trimmed = maintainer_url.trim_end_matches('/');
        let base = trimmed.strip_suffix("/secrets").unwrap_or(trimmed).to_string();
        PqServeTarget::Proxy {
            base,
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
            match read_capped(r, MAX_RESPONSE_BYTES).await {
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
                b"who" => Err(ServeError::Forbidden("x".into())),
                b"slow" => Err(ServeError::RateLimited),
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
        assert_eq!(post(r.clone(), PULL_PATH, b"who".to_vec()).await.0, StatusCode::FORBIDDEN);
        assert_eq!(post(r.clone(), PULL_PATH, b"slow".to_vec()).await.0, StatusCode::TOO_MANY_REQUESTS);
        // No unsolicited large uploads: the old push routes are gone and bodies are capped.
        assert_eq!(post(r.clone(), "/pq/v1/dealing", b"ok".to_vec()).await.0, StatusCode::NOT_FOUND);
        assert_eq!(post(r.clone(), "/pq/v1/opening", b"ok".to_vec()).await.0, StatusCode::NOT_FOUND);
        assert_eq!(post(r, PULL_PATH, vec![0u8; MAX_REQUEST_BYTES + 1]).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn proxy_base_from_secrets_url() {
        for (u, want) in [
            ("http://m:9000/secrets", "http://m:9000"),
            ("http://m:9000/secrets/", "http://m:9000"),
            ("http://m:9000", "http://m:9000"),
        ] {
            match PqServeTarget::proxy_from_secrets_url(u) {
                PqServeTarget::Proxy { base, .. } => assert_eq!(base, want),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn backoff_schedule() {
        use super::super::wire::MsgKind;
        let b = Backoff::default();
        let p = RetryPolicy { initial: Duration::from_secs(10), max: Duration::from_secs(60) };
        let (s, slot) = ([1u8; 32], 2u64);
        assert!(b.due(MsgKind::Dealing, &s, slot));
        b.record(MsgKind::Dealing, &s, slot, false, &p);
        assert!(!b.due(MsgKind::Dealing, &s, slot)); // backing off
        assert!(b.due(MsgKind::Opening, &s, slot)); // independent key
        assert!(b.due(MsgKind::Dealing, &s, slot + 1)); // other slot
        b.record(MsgKind::Dealing, &s, slot, true, &p);
        assert!(!b.due(MsgKind::Dealing, &s, slot)); // done
        b.forget_session(&s);
        assert!(b.due(MsgKind::Dealing, &s, slot));
        b.give_up(MsgKind::Opening, &s, 5);
        assert!(!b.due(MsgKind::Opening, &s, 5));
        let zero = RetryPolicy { initial: Duration::ZERO, max: Duration::ZERO };
        b.record(MsgKind::Dealing, &s, slot, false, &zero);
        assert!(b.due(MsgKind::Dealing, &s, slot));
    }

    #[test]
    fn rate_limiter_is_per_requester() {
        let l = RateLimiter::new(RateLimit { burst: 3, per_sec: 0 });
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert!(l.allow(&a) && l.allow(&a) && l.allow(&a));
        assert!(!l.allow(&a));
        assert!(l.allow(&b), "another requester has its own bucket");
        let fast = RateLimiter::new(RateLimit { burst: 1, per_sec: 1_000_000 });
        assert!(fast.allow(&a));
        std::thread::sleep(Duration::from_millis(2));
        assert!(fast.allow(&a), "refilled");
    }
}
