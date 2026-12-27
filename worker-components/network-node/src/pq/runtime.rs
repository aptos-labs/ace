// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The resources the protocol instances of one process share: the chain connection, the state
//! store, the account key, the pull client and the pull server.
//!
//! There is one [`Runtime`] per process. The first protocol instance that needs it opens it from
//! its own configuration ([`Runtime::shared`]); later instances, in the same process, get the
//! same one. Protocols never open, close or configure these resources; they ask the runtime.
//!
//! **Serving.** `POST /pq/v1/fetch` ([`super::pq_router`]) is answered by [`Runtime::serve`]:
//! it decodes the pull request, checks it is addressed to this node and signed by the requester's
//! on-chain key, rate-limits per requester, and hands it to the [`PullHandler`] that the protocol
//! instance responsible for the item registered ([`Runtime::register`]): a VSS dealer for
//! dealings, a DKR old holder for masked openings. Until a handler is registered the answer is
//! "not ready" and the requester retries.
//!
//! **Erasing an epoch change** ([`Runtime::erase_attempt`], protocols.md §6.5). Everything of
//! an attempt is deleted from the state store, and the handlers registered for its sessions are
//! dropped with the caches they hold. Protocol instances stop as soon as their epoch change is
//! erased ([`Runtime::is_erased`]).

use super::chain::{AptosPqChain, PqChain};
use super::keys;
use super::shares::Scope;
use super::transport::{
    pq_router, Backoff, FetchError, HttpTransport, PqServe, PqServeTarget, RateLimit, RateLimiter,
    RetryPolicy, ServeError,
};
use super::types::{addr_hex, parse_addr, Addr};
use super::wire::{self, MsgKind, PullRequest, SignedPullRequest};
use crate::wlog;
use ace_state_store::PqState;
use anyhow::{anyhow, bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::OnceCell;
use vss_common::{normalize_account_addr, parse_ed25519_signing_key_hex, AptosRpc};

/// What a process connects to. Every protocol's configuration carries it; the first protocol
/// instance of the process opens the [`Runtime`] from it, the others find it open.
#[derive(Debug, Clone)]
pub struct Connect {
    pub rpc_url: String,
    pub rpc_api_key: Option<String>,
    pub rpc_gas_key: Option<String>,
    /// The address the ACE packages are published at. `Some`: every session call goes to the
    /// packages there. `None`: each call goes to the version that created the session it is about
    /// (the maintainer, which follows version handoffs).
    pub ace_contract: Option<String>,
    pub account_addr: String,
    /// Ed25519 private key hex (0x prefix optional).
    pub account_sk_hex: String,
    /// `file://…`, `sqlite://…`, … ([`ace_state_store`]).
    pub state_store: String,
}

/// How long a requester's on-chain authentication key is cached by the serving side.
const AUTH_KEY_CACHE_TTL: Duration = Duration::from_secs(60);
const AUTH_KEY_CACHE_MAX: usize = 4096;

pub type ServeResult = std::result::Result<Vec<u8>, ServeError>;

/// Answers the pull requests for one session (see module docs).
#[async_trait::async_trait]
pub trait PullHandler: Send + Sync {
    async fn handle(&self, rt: &Runtime, request: &PullRequest) -> ServeResult;
}

struct Registered {
    scope: Scope,
    handler: Arc<dyn PullHandler>,
}

pub struct Runtime {
    connect: Connect,
    chain: Arc<AptosPqChain>,
    store: Arc<PqState>,
    sk: ed25519_dalek::SigningKey,
    transport: HttpTransport,
    limiter: RateLimiter,
    auth_keys: Mutex<HashMap<Addr, ([u8; 32], Instant)>>,
    handlers: Mutex<HashMap<(MsgKind, Addr), Registered>>,
    erased: Mutex<HashSet<Addr>>,
    /// Held while an attempt's `dkr_seed` may be created: every DKR of the attempt deals from
    /// the same one, so two dealers must never both sample it.
    seed_lock: tokio::sync::Mutex<()>,
    warned: Mutex<HashSet<String>>,
    listening: OnceCell<()>,
}

static SHARED: OnceCell<Arc<Runtime>> = OnceCell::const_new();

impl Runtime {
    /// The process's runtime; opened from `connect` if this is the first call.
    pub async fn shared(connect: &Connect) -> Result<Arc<Runtime>> {
        let rt = SHARED.get_or_try_init(|| async { Runtime::open(connect).await.map(Arc::new) }).await?;
        if normalize_account_addr(&rt.connect.account_addr) != normalize_account_addr(&connect.account_addr) {
            bail!("this process already runs as account {}, not {}", rt.connect.account_addr, connect.account_addr);
        }
        Ok(rt.clone())
    }

    async fn open(connect: &Connect) -> Result<Runtime> {
        let rpc = AptosRpc::new_with_gas_key(connect.rpc_url.clone(), connect.rpc_api_key.clone(), connect.rpc_gas_key.clone());
        let sk = parse_ed25519_signing_key_hex(&connect.account_sk_hex)?;
        let mut chain = AptosPqChain::new(rpc, &normalize_account_addr(&connect.account_addr), sk.clone())?;
        if let Some(ace) = &connect.ace_contract {
            chain = chain.pinned_to(parse_addr(&normalize_account_addr(ace))?);
        }
        let store = crate::state_store::open_state_store(Some(&connect.state_store))
            .await?
            .ok_or_else(|| anyhow!("--state-store is required"))?;
        Ok(Runtime {
            connect: connect.clone(),
            chain: Arc::new(chain),
            store,
            sk,
            transport: HttpTransport::new(),
            limiter: RateLimiter::new(RateLimit::default()),
            auth_keys: Mutex::new(HashMap::new()),
            handlers: Mutex::new(HashMap::new()),
            erased: Mutex::new(HashSet::new()),
            seed_lock: tokio::sync::Mutex::new(()),
            warned: Mutex::new(HashSet::new()),
            listening: OnceCell::new(),
        })
    }

    pub fn connect(&self) -> &Connect {
        &self.connect
    }

    pub fn chain(&self) -> &Arc<AptosPqChain> {
        &self.chain
    }

    pub fn store(&self) -> &PqState {
        &self.store
    }

    pub fn me(&self) -> Addr {
        self.chain.me()
    }

    pub fn sk(&self) -> &ed25519_dalek::SigningKey {
        &self.sk
    }

    /// Log `msg` the first time `key` is seen.
    pub fn warn_once(&self, key: String, msg: impl FnOnce() -> String) {
        if self.warned.lock().unwrap().insert(key) {
            wlog!("{}", msg());
        }
    }

    /// The pull route on `port`, for a process that has no HTTP server of its own. The first call
    /// binds; later calls find it bound.
    pub async fn serve_on(self: &Arc<Self>, port: u16) -> Result<()> {
        let rt = self.clone();
        self.listening
            .get_or_try_init(|| async move {
                let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await.with_context(|| format!("bind port {port}"))?;
                let app = pq_router(PqServeTarget::Local(rt));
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

    // ── Epoch changes: erasure ───────────────────────────────────────────────

    /// The share of `keypair_id` stored under epoch change `ec`, with the session that produced it.
    pub async fn load_share(&self, keypair_id: &Addr, ec: &Addr) -> Result<Option<(Addr, pilvi::Share)>> {
        match self.store.get_share(&addr_hex(keypair_id), ec).await? {
            None => Ok(None),
            Some(raw) => super::shares::decode_share_record(&raw).map(Some),
        }
    }

    /// Epoch changes this node holds material of: every epoch change with a seed, share or
    /// scratch stored under it, and every attempt with an `att/<A>/` entry under another one.
    pub async fn held_epoch_changes(&self) -> Vec<Addr> {
        let mut held: HashSet<Addr> = self.store.epoch_changes().await.into_iter().collect();
        for (_, name) in self.store.scratch_entries("att/").await {
            let id = name.strip_prefix("att/").and_then(|r| r.get(..64)).and_then(|h| hex::decode(h).ok());
            if let Some(a) = id.and_then(|b| Addr::try_from(b.as_slice()).ok()) {
                held.insert(a);
            }
        }
        let mut out: Vec<Addr> = held.into_iter().collect();
        out.sort();
        out
    }

    /// Erase everything of epoch change `ec`: what is stored under it (epoch seed, any share
    /// assembled in it, its scratch) and every `att/<ec>/` entry under any epoch change
    /// (`a_j(β_i)`, `dkr_seed`), plus the handlers (and their caches) of its sessions. Protocol
    /// instances of it stop. Returns the number of store entries deleted.
    pub async fn erase_attempt(&self, ec: &Addr) -> Result<usize> {
        self.erased.lock().unwrap().insert(*ec);
        self.handlers.lock().unwrap().retain(|_, r| r.scope.ns != *ec && r.scope.old_ns != Some(*ec));
        let entries = self.store.scratch_entries(&keys::attempt_prefix(ec)).await;
        self.store.delete_scratch_entries(&entries).await?;
        let r = self.store.gc_where(|e| e != ec).await?;
        Ok(entries.len()
            + r.seeds_deleted.len()
            + r.shares_deleted.len()
            + r.scratch_deleted.len()
            + r.ledger_versions_deleted.len())
    }

    pub fn is_erased(&self, ec: &Addr) -> bool {
        self.erased.lock().unwrap().contains(ec)
    }

    /// Serialize the creation of `dkr_seed`s (see the field).
    pub async fn lock_seed_creation(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.seed_lock.lock().await
    }

    // ── Pull client ──────────────────────────────────────────────────────────

    /// One pull of `kind` for `session` / `requester_pos` from `from`, reached at `endpoint` (the
    /// one the session lists for it); answered in-process when `from` is this node and this process serves it.
    pub async fn fetch(
        &self,
        from: &Addr,
        endpoint: &str,
        kind: MsgKind,
        session: &Addr,
        requester_pos: u64,
    ) -> Result<Vec<u8>, FetchError> {
        let req = SignedPullRequest::signed(&self.sk, kind, *session, self.me(), requester_pos, *from);
        // This node's own item is answered in-process if this process serves it; otherwise (the
        // dealer is another process of this node) it is pulled from the endpoint like any other.
        if *from == self.me() && self.handlers.lock().unwrap().contains_key(&(kind, *session)) {
            return self.serve_verified(kind, &req.request).await.map_err(ServeError::into_fetch_error);
        }
        self.transport.fetch(from, endpoint, wire::encode(&req)).await
    }

    /// Pull item `(kind, session, slot)` (asking as the holder of position `requester_pos`)
    /// unless it is backing off in `backoff`, check and store it with `accept`. `true` = stored now. A "never" answer stops further pulls of the item.
    #[allow(clippy::too_many_arguments)]
    pub async fn pull<F, Fut>(
        &self,
        backoff: &Backoff,
        from: &Addr,
        endpoint: &str,
        kind: MsgKind,
        session: &Addr,
        slot: u64,
        requester_pos: u64,
        accept: F,
    ) -> bool
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        if !backoff.due(kind, session, slot) {
            return false;
        }
        let retry = RetryPolicy::default();
        let r = match self.fetch(from, endpoint, kind, session, requester_pos).await {
            Ok(body) => accept(body).await.map_err(|e| FetchError::Retry(format!("{e:#}"))),
            Err(e) => Err(e),
        };
        let (s, f) = (hex::encode(&session[..4]), hex::encode(&from[..4]));
        match r {
            Ok(()) => {
                backoff.record(kind, session, slot, true, &retry);
                true
            }
            Err(FetchError::Gone(m)) => {
                backoff.give_up(kind, session, slot);
                wlog!("pq: [pull {s}] {kind:?} {slot} from {f}: {m} (not asking again)");
                false
            }
            Err(FetchError::Retry(m)) => {
                backoff.record(kind, session, slot, false, &retry);
                self.warn_once(format!("pull/{kind:?}/{}/{slot}", hex::encode(session)), || {
                    format!("pq: [pull {s}] {kind:?} {slot} from {f}: {m} (retrying with backoff)")
                });
                false
            }
        }
    }

    // ── Pull server ──────────────────────────────────────────────────────────

    /// Answer pulls of `kind` for `session` with `handler`, for as long as `scope`'s epoch change
    /// is not erased. Replaces the handler of an earlier registration of the same item.
    pub fn register(&self, kind: MsgKind, session: Addr, scope: Scope, handler: Arc<dyn PullHandler>) {
        self.handlers.lock().unwrap().insert((kind, session), Registered { scope, handler });
    }

    /// The requester's on-chain authentication key (cached for [`AUTH_KEY_CACHE_TTL`]).
    async fn requester_auth_key(&self, who: &Addr) -> Result<[u8; 32]> {
        if let Some((k, at)) = self.auth_keys.lock().unwrap().get(who) {
            if at.elapsed() < AUTH_KEY_CACHE_TTL {
                return Ok(*k);
            }
        }
        let k = self.chain.auth_key(who).await?;
        let mut m = self.auth_keys.lock().unwrap();
        if m.len() >= AUTH_KEY_CACHE_MAX {
            m.clear();
        }
        m.insert(*who, (k, Instant::now()));
        Ok(k)
    }

    /// Answer a pull request (wire-formats §5.8): decode, check it is for this node, check the
    /// requester's signature against its on-chain key, rate-limit per requester, serve.
    pub async fn serve(&self, body: &[u8]) -> ServeResult {
        let (kind, req) = wire::decode_pull_request(body).map_err(|e| rejected(format!("{e:#}")))?;
        if req.request.responder != self.me() {
            return Err(rejected("request is addressed to another node"));
        }
        let auth = self
            .requester_auth_key(&req.request.requester)
            .await
            .map_err(|e| forbidden(format!("requester account: {e:#}")))?;
        req.verify_signature(&auth).map_err(|e| forbidden(format!("{e:#}")))?;
        if !self.limiter.allow(&req.request.requester) {
            return Err(ServeError::RateLimited);
        }
        self.serve_verified(kind, &req.request).await
    }

    /// [`Runtime::serve`] after the signature (or for this node's own pulls).
    async fn serve_verified(&self, kind: MsgKind, r: &PullRequest) -> ServeResult {
        let handler = self.handlers.lock().unwrap().get(&(kind, r.session)).map(|h| h.handler.clone());
        match handler {
            Some(h) => h.handle(self, r).await,
            None => Err(not_ready("this node is not serving that session yet")),
        }
    }
}

#[async_trait::async_trait]
impl PqServe for Runtime {
    async fn serve(&self, request: &[u8]) -> ServeResult {
        Runtime::serve(self, request).await
    }
}

pub fn rejected(e: impl std::fmt::Display) -> ServeError {
    ServeError::Rejected(e.to_string())
}

pub fn forbidden(e: impl std::fmt::Display) -> ServeError {
    ServeError::Forbidden(e.to_string())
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
