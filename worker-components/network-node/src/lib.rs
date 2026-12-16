// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Supervisor for one worker.
//!
//! Three deployment modes:
//!
//! * `Monolith` (default, backwards-compatible): one process does **both** secret
//!   maintenance (URH share reconstruction, `network::touch`, epoch-change-cur/nxt)
//!   and user request handling (`POST /` on `port`).
//! * `Maintainer`: secret maintenance only. Same URH/touch/epoch-change loop as
//!   monolith, but the HTTP surface is **`GET /secrets`** (current + previous
//!   epoch shares, with `eval_point` baked in) instead of `POST /`. No
//!   user-request verification; no chain-RPC config needed.
//! * `Handler`: user request handling only. No state polling, no URH, no chain
//!   account or PKE key. Fetches the secrets snapshot from a peer maintainer's
//!   `/secrets` on demand with a 1-second singleflight cache.
//!
//! The split lets the maintainer remain a `min/max=1` singleton (it owns the
//! on-chain DKR ordering invariant) while handlers scale out horizontally
//! behind a load balancer.
//!
//! **Optional persistent state store.** When `MaintainerConfig::state_store`
//! is set (`--state-store <url>`), the maintainer (monolith or maintainer
//! mode) opens an [`ace_state_store::PqState`] — AEAD-encrypted at rest with a
//! key derived from the account key — for post-quantum secret material that
//! cannot be re-read from chain. The maintainer is its only writer; handlers
//! never open it and keep pulling from `GET /secrets`. With a state store the
//! maintainer also runs the PQ node ([`pq::PqMaintainer`]): per-epoch X-Wing
//! keys, PQ DKG/DKR roles, the PQ pull route (`POST /pq/v1/fetch`, which
//! handlers forward to the maintainer: peers pull dealings and masked openings
//! from this node), and the epoch decryption keys in the `/secrets` snapshot. When unset, behavior is exactly as before.

pub mod crypto;
mod http_server;
pub mod pq;
mod secret_usage;
pub mod secrets;
pub mod verify;

/// ISO 8601 UTC timestamp with millisecond precision, e.g. `2026-04-30T16:53:26.877Z`.
pub fn now_utc_iso() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let d   = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let sec = d.as_secs();
    let ms  = d.subsec_millis();
    let days = sec / 86400;
    let t    = sec % 86400;
    let (h, m, s) = (t / 3600, (t % 3600) / 60, t % 60);
    let z    = days as i64 + 719_468;
    let era  = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe  = (z - era * 146_097) as u64;
    let yoe  = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy  = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp   = (5 * doy + 2) / 153;
    let day  = doy - (153 * mp + 2) / 5 + 1;
    let mon  = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr   = yoe as i64 + era * 400 + if mon <= 2 { 1 } else { 0 };
    format!("{yr:04}-{mon:02}-{day:02}T{h:02}:{m:02}:{s:02}.{ms:03}Z")
}

/// Log a line to stderr with a UTC timestamp prefix.
#[macro_export]
macro_rules! wlog {
    ($($arg:tt)*) => { eprintln!("[{}] {}", $crate::now_utc_iso(), format_args!($($arg)*)) };
}

use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, RwLock, Semaphore};
use vss_common::{
    normalize_account_addr, parse_ed25519_signing_key_hex, should_submit_rotating_touch, AptosRpc,
};

use crate::secrets::{LocalSecrets, RemoteSecrets, SecretsProvider, ShareEntry};

// ── Per-chain RPC configuration ──────────────────────────────────────────────

/// Pre-built RPC clients for all supported chains.
/// Clients are constructed once at startup and shared across all requests.
pub struct ChainRpcConfig {
    pub aptos_mainnet: AptosRpc,                     // chain_id=1
    pub aptos_testnet: AptosRpc,                     // chain_id=2
    pub aptos_localnet: AptosRpc,                    // chain_id=4
    pub aptos_shelbynet: AptosRpc,                   // chain_id=119
    pub aptos_shelby_private_beta: Option<AptosRpc>, // chain_id=125
    pub solana_mainnet_beta: String,
    pub solana_testnet: String,
    pub solana_devnet: String,
    pub solana_client: reqwest::Client,
}

impl ChainRpcConfig {
    pub fn aptos_rpc_for_chain_id(&self, chain_id: u8) -> Result<&AptosRpc> {
        match chain_id {
            1 => Ok(&self.aptos_mainnet),
            2 => Ok(&self.aptos_testnet),
            4 => Ok(&self.aptos_localnet),
            119 => Ok(&self.aptos_shelbynet),
            125 => self.aptos_shelby_private_beta.as_ref().ok_or_else(|| {
                anyhow!(
                    "no Aptos RPC configured for chain_id 125 (shelby-private-beta); \
                     set --aptos-shelby-private-beta-api"
                )
            }),
            _ => Err(anyhow!("no Aptos RPC configured for chain_id {}", chain_id)),
        }
    }

    pub fn solana_rpc_for_chain_name(&self, name: &str) -> Result<String> {
        Ok(match name {
            "localnet" | "localhost" => "http://127.0.0.1:8899".to_string(),
            "devnet" => self.solana_devnet.clone(),
            "testnet" => self.solana_testnet.clone(),
            "mainnet-beta" => self.solana_mainnet_beta.clone(),
            other => return Err(anyhow!("verify_solana: unsupported chain name '{}'", other)),
        })
    }
}

// ── Memory-based concurrency limit ───────────────────────────────────────────

fn read_cgroup_memory_limit() -> Option<usize> {
    if let Ok(s) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
        let s = s.trim();
        if s != "max" {
            if let Ok(n) = s.parse::<usize>() {
                return Some(n);
            }
        }
        return None;
    }
    if let Ok(s) = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes") {
        if let Ok(n) = s.trim().parse::<usize>() {
            if n < (1usize << 62) {
                return Some(n);
            }
        }
    }
    None
}

/// Derives `max_concurrent_requests` from a cgroup memory limit.
///
/// Constants come from `bench-request-mem` (release build, macOS M-series),
/// scaled up by 1.5× for headroom against real Linux + TLS workloads:
///   measured per-request ≈ 66 KiB  →  100 KiB used
///   measured baseline    ≈ 182 KiB →  256 KiB used
fn derive_max_concurrent(memory_limit: usize) -> usize {
    const BASELINE: usize = 256 * 1024;
    const PER_REQUEST: usize = 100 * 1024;
    const MIN: usize = 10;
    (memory_limit.saturating_sub(BASELINE) / PER_REQUEST).max(MIN)
}

fn resolve_max_concurrent(explicit: Option<usize>) -> usize {
    const DEFAULT_MAX_CONCURRENT: usize = 100;
    explicit.unwrap_or_else(|| match read_cgroup_memory_limit() {
        Some(limit) => {
            let mc = derive_max_concurrent(limit);
            wlog!(
                "network-node: cgroup memory limit {:.0} MiB → max_concurrent_requests={}",
                limit as f64 / (1024.0 * 1024.0),
                mc,
            );
            mc
        }
        None => {
            wlog!(
                "network-node: no cgroup memory limit detected, \
                 max_concurrent_requests={DEFAULT_MAX_CONCURRENT} (default)"
            );
            DEFAULT_MAX_CONCURRENT
        }
    })
}

const ADMIN_STATUS_PORT_OFFSET: u16 = 1000;

fn admin_status_port(public_port: u16) -> Option<u16> {
    public_port.checked_add(ADMIN_STATUS_PORT_OFFSET)
}

// ── Top-level run configuration ───────────────────────────────────────────────

/// Deployment mode. See module-level docs.
pub enum Mode {
    /// One process does everything (default; backwards-compatible).
    /// `handler` is `None` for chain-touching-only deployments that don't
    /// serve user requests (e.g. test setups exercising DKG only).
    Monolith {
        maintainer: MaintainerConfig,
        handler: Option<HandlerLocalConfig>,
    },
    /// Secret maintenance only; serves `GET /secrets` on `port`.
    Maintainer {
        maintainer: MaintainerConfig,
        port: u16,
    },
    /// Request handling only; pulls secrets from a peer maintainer.
    /// `pke_dk` is loaded directly from CLI — it never crosses the wire.
    Handler {
        maintainer_url: String,
        pke_dk: String,
        port: u16,
        chain_rpc: ChainRpcConfig,
        max_concurrent: Option<usize>,
        /// Optional disaster-recovery reconstructor public key (hex of BCS `sig::PublicKey`).
        reconstructor_pk: Option<String>,
        /// ACE contract address (may be empty in handler-only mode); used for the
        /// reconstruction domain check when reconstruction is enabled.
        ace_addr: String,
        /// ACE deployment fullnode URL; used to fetch the chain id for the
        /// reconstruction domain check when reconstruction is enabled.
        ace_deployment_api: String,
    },
}

/// Fields needed for secret maintenance (URH + on-chain DKR/touch).
pub struct MaintainerConfig {
    pub ace_deployment_api: String,
    pub ace_deployment_apikey: Option<String>,
    pub ace_deployment_gaskey: Option<String>,
    pub ace_deployment_addr: String,
    pub account_addr: String,
    pub account_sk_hex: String,
    /// PKE decryption key (hex). Held here by maintainer (needed for VSS
    /// share decryption during DKR/URH); also passed to monolith/handler
    /// for user-request decryption. Never crosses the `/secrets` wire.
    pub pke_dk: String,
    /// Optional `--state-store <url>` (file://, sqlite://, redis://,
    /// postgres://, s3://). `None` ⇒ no persistent state store; v5 behavior
    /// is unchanged.
    pub state_store: Option<String>,
}

/// Fields needed for the user-request HTTP server when running in the same
/// process as the maintainer (monolith only).
pub struct HandlerLocalConfig {
    pub port: u16,
    pub chain_rpc: ChainRpcConfig,
    pub max_concurrent: Option<usize>,
    /// Optional disaster-recovery reconstructor public key (hex of BCS `sig::PublicKey`).
    pub reconstructor_pk: Option<String>,
}

// ── BCS mirror of ace::network::StateViewV0 ─────────────────────────────────

#[allow(dead_code)]
#[derive(serde::Deserialize)]
struct BcsSecretRequest {
    expected_usage: u64,
    note: String,
}

#[allow(dead_code)]
#[derive(serde::Deserialize)]
struct BcsProposedEpochConfig {
    nodes: Vec<[u8; 32]>,
    threshold: u64,
    epoch_duration_micros: u64,
    secrets_to_retain: Vec<[u8; 32]>,
    new_secrets: Vec<BcsSecretRequest>,
    description: String,
    target_epoch: u64,
}

#[allow(dead_code)]
#[derive(serde::Deserialize)]
struct BcsProposalView {
    proposal: BcsProposedEpochConfig,
    voting_session: [u8; 32],
    votes: Vec<bool>,
    voting_passed: bool,
}

#[derive(serde::Deserialize)]
struct BcsEpochChangeView {
    #[allow(dead_code)]
    triggering_proposal_idx: Option<u64>,
    session_addr: [u8; 32],
    nxt_nodes: Vec<[u8; 32]>,
    #[allow(dead_code)]
    nxt_threshold: u64,
}

#[allow(dead_code)]
#[derive(serde::Deserialize)]
struct BcsSecretInfo {
    current_session: [u8; 32],
    keypair_id: [u8; 32],
    scheme: u8,
    expected_usage: u64,
    note: String,
}

#[derive(serde::Deserialize)]
struct BcsStateViewV0 {
    epoch: u64,
    epoch_start_time_micros: u64,
    epoch_duration_micros: u64,
    cur_nodes: Vec<[u8; 32]>,
    #[allow(dead_code)]
    cur_threshold: u64,
    secrets: Vec<BcsSecretInfo>,
    proposals: Vec<Option<BcsProposalView>>,
    epoch_change_info: Option<BcsEpochChangeView>,
}

fn addr_bytes_to_string(addr: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(addr))
}

async fn fetch_state_view_v0(rpc: &AptosRpc, ace: &str) -> Result<BcsStateViewV0> {
    let result = rpc
        .call_view(&format!("{}::network::state_view_v0_bcs", ace), &[])
        .await?;
    let hex = result
        .first()
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("expected string in state_view_v0_bcs result"))?;
    let bytes = hex::decode(hex.trim_start_matches("0x"))?;
    bcs::from_bytes(&bytes).map_err(|e| anyhow!("bcs decode StateViewV0: {}", e))
}

// ── Task lifecycle helpers ───────────────────────────────────────────────────

fn stop_tasks(tasks: &mut HashMap<String, oneshot::Sender<()>>) {
    for (_, tx) in tasks.drain() {
        let _ = tx.send(());
    }
}

/// Stop every task except the one keyed `keep`.
fn stop_tasks_except(tasks: &mut HashMap<String, oneshot::Sender<()>>, keep: &str) {
    let stale: Vec<String> = tasks.keys().filter(|k| k.as_str() != keep).cloned().collect();
    for k in stale {
        if let Some(tx) = tasks.remove(&k) {
            let _ = tx.send(());
            wlog!("network-node: stopped epoch-change worker for session={} (no longer running)", k);
        }
    }
}

// ── Dispatch ─────────────────────────────────────────────────────────────────

pub async fn run(mode: Mode, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    match mode {
        Mode::Monolith { maintainer, handler } => {
            run_with_maintainer(maintainer, handler, None, shutdown_rx).await
        }
        Mode::Maintainer { maintainer, port } => {
            run_with_maintainer(maintainer, None, Some(port), shutdown_rx).await
        }
        Mode::Handler {
            maintainer_url,
            pke_dk,
            port,
            chain_rpc,
            max_concurrent,
            reconstructor_pk,
            ace_addr,
            ace_deployment_api,
        } => {
            run_handler(
                maintainer_url,
                pke_dk,
                port,
                chain_rpc,
                max_concurrent,
                reconstructor_pk,
                ace_addr,
                ace_deployment_api,
                shutdown_rx,
            )
            .await
        }
    }
}

/// Parse the optional `--reconstructor-pk` (hex of a BCS-serialized generic
/// `sig::PublicKey`) into the shared `AppState` form. `None` in ⇒ `None` out
/// (feature off). Logs loudly when the disaster-recovery backdoor is enabled.
fn parse_reconstructor_pk(
    hex_opt: &Option<String>,
) -> Result<Option<Arc<vss_common::sig::PublicKey>>> {
    let Some(hex_str) = hex_opt.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let raw = hex::decode(hex_str.trim_start_matches("0x"))
        .map_err(|e| anyhow::anyhow!("reconstructor_pk hex decode: {}", e))?;
    let pk = vss_common::sig::PublicKey::from_bytes(&raw)
        .map_err(|e| anyhow::anyhow!("reconstructor_pk decode: {:#}", e))?;
    wlog!(
        "network-node: RECONSTRUCTION ENABLED — this node will release raw scalar shares to \
         requests signed by reconstructor_pk (scheme={})",
        pk.scheme()
    );
    Ok(Some(Arc::new(pk)))
}

/// Best-effort fetch of the ACE chain id from the deployment fullnode, for the
/// reconstruction domain check. Logs and returns `None` on failure (the check
/// then falls back to `ace_addr` + signature-only separation).
async fn fetch_ace_chain_id(rpc: &AptosRpc) -> Option<u8> {
    match rpc.get_chain_id().await {
        Ok(id) => Some(id),
        Err(e) => {
            wlog!(
                "network-node: could not fetch ACE chain_id for reconstruction domain check: {:#}",
                e
            );
            None
        }
    }
}

/// Parse a normalized ACE address (`0x`-prefixed 64-hex) into `[u8; 32]` for the
/// reconstruction domain check. Returns `None` for an empty/missing address.
fn parse_ace_addr_opt(ace_addr: &str) -> Option<[u8; 32]> {
    let raw = ace_addr.trim().trim_start_matches("0x");
    if raw.is_empty() {
        return None;
    }
    let bytes = hex::decode(raw).ok()?;
    bytes.try_into().ok()
}

// ── Persistent state store ───────────────────────────────────────────────────

/// Open the optional persistent state store. `None`/empty URL ⇒ `Ok(None)`.
///
/// Values are encrypted with `k_state = KDF(account_sk, "ace-state-v1")`, so
/// the store must be opened with the same account key that wrote it.
pub async fn open_state_store(
    url: Option<&str>,
    account_sk: &ed25519_dalek::SigningKey,
) -> Result<Option<Arc<ace_state_store::PqState>>> {
    let Some(url) = url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let spec = ace_state_store::StoreUrl::parse(url)?;
    let raw = ace_state_store::open_spec(&spec)
        .await
        .map_err(|e| anyhow!("open state store {}: {:#}", spec.redacted(), e))?;
    let seed = zeroize::Zeroizing::new(account_sk.to_bytes());
    let state = ace_state_store::PqState::open_encrypted(raw, seed.as_ref())
        .await
        .map_err(|e| {
            anyhow!(
                "load state store {}: {:#} (if the account key changed, the old store \
                 cannot be decrypted; point --state-store at an empty location)",
                spec.redacted(),
                e
            )
        })?;
    let held: Vec<String> = state.epoch_changes().await.iter().map(ace_state_store::epoch_change_hex).collect();
    wlog!(
        "network-node: state store opened (backend={} url={} epoch_changes={:?})",
        spec.backend.name(),
        spec.redacted(),
        held
    );
    Ok(Some(Arc::new(state)))
}

// ── Maintainer / monolith ─────────────────────────────────────────────────────

async fn run_with_maintainer(
    config: MaintainerConfig,
    handler_local: Option<HandlerLocalConfig>,
    secrets_server_port: Option<u16>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Result<()> {
    let rpc = AptosRpc::new_with_gas_key(
        config.ace_deployment_api.clone(),
        config.ace_deployment_apikey.clone(),
        config.ace_deployment_gaskey.clone(),
    );
    let sk = parse_ed25519_signing_key_hex(&config.account_sk_hex)?;
    let vk = sk.verifying_key();
    let account_addr = normalize_account_addr(&config.account_addr);
    let ace = normalize_account_addr(&config.ace_deployment_addr);

    // Optional persistent PQ state (single writer: this process). With it, the
    // PQ node runs: per-epoch X-Wing keys, PQ DKG/DKR roles, state-store GC by
    // epoch change, and the epoch decryption keys in the `/secrets` snapshot
    // (`pq::maintainer`). Without it, v5 behavior is unchanged.
    let pq_state = open_state_store(config.state_store.as_deref(), &sk).await?;
    let pq_maintainer = match &pq_state {
        Some(store) => Some(pq::PqMaintainer::start(
            rpc.clone(),
            ace.clone(),
            &account_addr,
            sk.clone(),
            store.clone(),
        )?),
        None => None,
    };
    let pq_routes = || {
        pq_maintainer
            .as_ref()
            .map(|m| pq::pq_router(m.serve_target()))
    };

    let pke_dk_bytes: Arc<Vec<u8>> = {
        let raw = config.pke_dk.trim().trim_start_matches("0x");
        Arc::new(hex::decode(raw).map_err(|e| anyhow::anyhow!("pke_dk decode: {}", e))?)
    };

    let ec_rpc_url = config.ace_deployment_api.clone();
    let ec_rpc_api_key = config.ace_deployment_apikey.clone();
    let ec_rpc_gas_key = config.ace_deployment_gaskey.clone();
    let ec_account_sk_hex = config.account_sk_hex.clone();
    let ec_pke_dk_hex = config.pke_dk.clone();

    wlog!(
        "network-node: starting (account={} ace={})",
        account_addr, ace
    );

    // `(keypair_id, epoch) → ShareEntry` — flat map, one lookup per request.
    // `eval_point`, `group_scheme`, and `expected_usage` are captured per-entry at URH
    // registration time so stale buffer-window entries from a previous epoch
    // use the right values even after committee membership changes.
    //
    // No separate "am I in the committee" flag: an empty map already means
    // "nothing to serve" (whether because the node is genuinely not in
    // `cur_nodes` or because URH hasn't completed yet). The handler returns
    // NotFound on lookup miss either way.
    let shares: Arc<RwLock<HashMap<(String, u64), ShareEntry>>> =
        Arc::new(RwLock::new(HashMap::new()));

    let expiry_queue: Arc<Mutex<Vec<(Instant, String, u64)>>> =
        Arc::new(Mutex::new(Vec::new()));

    let local = LocalSecrets::new(shares.clone());
    let deployment_dependency =
        http_server::DependencyTarget::aptos("ace_deployment_api", rpc.clone(), None);

    // Optional user-request server (monolith only).
    if let Some(h) = handler_local {
        let reconstructor_pk = parse_reconstructor_pk(&h.reconstructor_pk)?;
        // Fetch the ACE chain id for the reconstruction domain check (only when the
        // feature is on — avoids a startup RPC for nodes that don't need it).
        let recon_chain_id = if reconstructor_pk.is_some() {
            fetch_ace_chain_id(&rpc).await
        } else {
            None
        };
        let max_concurrent = resolve_max_concurrent(h.max_concurrent);
        let mut dependencies = vec![deployment_dependency.clone()];
        dependencies.extend(http_server::chain_rpc_dependency_targets(&h.chain_rpc));
        let mut public_config = http_server::PublicNodeConfig::new("monolith");
        public_config.account_addr = Some(account_addr.clone());
        public_config.ace_deployment_addr = Some(ace.clone());
        public_config.user_server = Some(http_server::PublicServerConfig { port: h.port });
        public_config.max_concurrent_requests = Some(max_concurrent);
        let status = Arc::new(http_server::NodeStatus::new(public_config, dependencies));
        let state = http_server::AppState {
            provider: Arc::new(SecretsProvider::Local(local.clone())),
            chain_rpc: Arc::new(h.chain_rpc),
            concurrency: Arc::new(Semaphore::new(max_concurrent)),
            pke_dk_bytes: pke_dk_bytes.clone(),
            status,
            reconstructor_pk,
            ace_addr: parse_ace_addr_opt(&ace),
            chain_id: recon_chain_id,
        };
        if let Some(admin_port) = admin_status_port(h.port) {
            tokio::spawn(http_server::run_user_admin_server(admin_port, state.clone()));
        }
        tokio::spawn(http_server::run_user_server(h.port, state, pq_routes()));
    }

    // Optional secrets server (maintainer mode).
    if let Some(port) = secrets_server_port {
        let mut public_config = http_server::PublicNodeConfig::new("maintainer");
        public_config.account_addr = Some(account_addr.clone());
        public_config.ace_deployment_addr = Some(ace.clone());
        public_config.secrets_server = Some(http_server::PublicServerConfig { port });
        let status = Arc::new(http_server::NodeStatus::new(
            public_config,
            vec![deployment_dependency.clone()],
        ));
        let state = http_server::SecretsServerState {
            local: local.clone(),
            status,
        };
        if let Some(admin_port) = admin_status_port(port) {
            tokio::spawn(http_server::run_secrets_admin_server(admin_port, state.clone()));
        }
        tokio::spawn(http_server::run_secrets_server(port, state, pq_routes()));
    }

    // Share cleanup timer.
    {
        let s = shares.clone();
        let eq = expiry_queue.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(tokio::time::Duration::from_secs(5));
            loop {
                ticker.tick().await;
                let now = Instant::now();
                let expired: Vec<(String, u64)> = {
                    let mut q = eq.lock().unwrap();
                    let (done, pending): (Vec<_>, Vec<_>) =
                        q.drain(..).partition(|(t, _, _)| *t <= now);
                    *q = pending;
                    done.into_iter().map(|(_, k, e)| (k, e)).collect()
                };
                if !expired.is_empty() {
                    let mut w = s.write().await;
                    for (keypair_id, epoch) in expired {
                        if w.remove(&(keypair_id.clone(), epoch)).is_some() {
                            wlog!(
                                "network-node: [cleanup] evicted keypair_id={} epoch={}",
                                keypair_id, epoch
                            );
                        }
                    }
                }
            }
        });
    }

    let mut urh_tasks: HashMap<String, oneshot::Sender<()>> = HashMap::new();
    let mut epoch_change_cur_tasks: HashMap<String, oneshot::Sender<()>> = HashMap::new();
    let mut epoch_change_nxt_tasks: HashMap<String, oneshot::Sender<()>> = HashMap::new();

    let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(5));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                wlog!("network-node: shutdown signal received.");
                stop_tasks(&mut urh_tasks);
                stop_tasks(&mut epoch_change_cur_tasks);
                stop_tasks(&mut epoch_change_nxt_tasks);
                return Ok(());
            }
            _ = interval.tick() => {}
        }

        let state = match fetch_state_view_v0(&rpc, &ace).await {
            Ok(s) => s,
            Err(e) => {
                wlog!("network-node: fetch state view error: {:#}", e);
                continue;
            }
        };

        // PQ node: view, erasure of what is no longer needed (by epoch change:
        // one per attempt, not by epoch number), epoch decryption keys for `/secrets`.
        if let Some(pq) = &pq_maintainer {
            let obs = pq::NetworkObservation {
                cur_nodes: state.cur_nodes.clone(),
                epoch_change: state
                    .epoch_change_info
                    .as_ref()
                    .map(|i| (i.session_addr, i.nxt_nodes.clone())),
                pq_secret_sessions: state
                    .secrets
                    .iter()
                    .filter(|s| s.scheme == secret_usage::GROUP_SCHEME_NONE)
                    .map(|s| s.current_session)
                    .collect(),
                pq_secrets: state
                    .secrets
                    .iter()
                    .filter(|s| s.scheme == secret_usage::GROUP_SCHEME_NONE)
                    .map(|s| (s.keypair_id, s.expected_usage))
                    .collect(),
            };
            pq.on_state(&obs, &local).await;
        }

        let cur_node_idx = state
            .cur_nodes
            .iter()
            .position(|n| addr_bytes_to_string(n) == account_addr);
        let in_cur_nodes = cur_node_idx.is_some();

        let now_micros = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64;
        let epoch_timed_out =
            now_micros >= state.epoch_start_time_micros.saturating_add(state.epoch_duration_micros);
        let has_approved_proposal = state
            .proposals
            .iter()
            .any(|p| p.as_ref().is_some_and(|pv| pv.voting_passed));
        if (state.epoch_change_info.is_some() || epoch_timed_out || has_approved_proposal)
            && cur_node_idx
                .map(|idx| should_submit_rotating_touch(idx, state.cur_nodes.len()))
                .unwrap_or(false)
        {
            if let Err(e) = rpc
                .submit_txn(
                    &sk,
                    &vk,
                    &account_addr,
                    &format!("{}::network::touch", ace),
                    &[],
                    &[],
                )
                .await
            {
                wlog!("network-node: network::touch error: {:#}", e);
            }
        }

        match &state.epoch_change_info {
            Some(info) => {
                let session = addr_bytes_to_string(&info.session_addr);
                // A FAILED attempt may have been replaced by a new one between two iterations:
                // stop the workers of any other epoch-change session.
                stop_tasks_except(&mut epoch_change_cur_tasks, &session);
                stop_tasks_except(&mut epoch_change_nxt_tasks, &session);

                if in_cur_nodes {
                    if !epoch_change_cur_tasks.contains_key(&session) {
                        let (tx, rx) = oneshot::channel::<()>();
                        epoch_change_cur_tasks.insert(session.clone(), tx);
                        let cfg = epoch_change_cur::RunConfig {
                            rpc_url: ec_rpc_url.clone(),
                            rpc_api_key: ec_rpc_api_key.clone(),
                            rpc_gas_key: ec_rpc_gas_key.clone(),
                            ace_contract: ace.clone(),
                            epoch_change_session: session.clone(),
                            account_addr: account_addr.clone(),
                            account_sk_hex: ec_account_sk_hex.clone(),
                            pke_dk_hex: ec_pke_dk_hex.clone(),
                        };
                        tokio::spawn(async move {
                            if let Err(e) = epoch_change_cur::run(cfg, rx).await {
                                wlog!("network-node: epoch-change-cur error: {:#}", e);
                            }
                        });
                        wlog!("network-node: started epoch-change-cur for session={}", session);
                    }
                } else {
                    stop_tasks(&mut epoch_change_cur_tasks);
                }

                let in_nxt_nodes = info.nxt_nodes.iter().any(|n| addr_bytes_to_string(n) == account_addr);
                if in_nxt_nodes {
                    if !epoch_change_nxt_tasks.contains_key(&session) {
                        let (tx, rx) = oneshot::channel::<()>();
                        epoch_change_nxt_tasks.insert(session.clone(), tx);
                        let cfg = epoch_change_nxt::RunConfig {
                            rpc_url: ec_rpc_url.clone(),
                            rpc_api_key: ec_rpc_api_key.clone(),
                            rpc_gas_key: ec_rpc_gas_key.clone(),
                            ace_contract: ace.clone(),
                            epoch_change_session: session.clone(),
                            account_addr: account_addr.clone(),
                            account_sk_hex: ec_account_sk_hex.clone(),
                            pke_dk_hex: ec_pke_dk_hex.clone(),
                        };
                        tokio::spawn(async move {
                            if let Err(e) = epoch_change_nxt::run(cfg, rx).await {
                                wlog!("network-node: epoch-change-nxt error: {:#}", e);
                            }
                        });
                        wlog!("network-node: started epoch-change-nxt for session={}", session);
                    }
                } else {
                    stop_tasks(&mut epoch_change_nxt_tasks);
                }
            }
            None => {
                stop_tasks(&mut epoch_change_cur_tasks);
                stop_tasks(&mut epoch_change_nxt_tasks);
            }
        }

        // This node's eval_point (1-based position) at the current epoch.
        // URH stores it alongside each share so the handler doesn't have to
        // re-derive committee state.
        let my_eval_point: Option<u64> = state
            .cur_nodes
            .iter()
            .position(|n| addr_bytes_to_string(n) == account_addr)
            .map(|i| (i + 1) as u64);

        // PQ secrets (no group) are not URH secrets: their shares come from the
        // PQ node's state store, not from on-chain VSS ciphertexts.
        let active_secrets: HashMap<String, (u64, String)> = if in_cur_nodes {
            state
                .secrets
                .iter()
                .filter(|s| s.scheme != secret_usage::GROUP_SCHEME_NONE)
                .map(|s| {
                    (
                        addr_bytes_to_string(&s.current_session),
                        (s.expected_usage, s.note.clone()),
                    )
                })
                .collect()
        } else {
            HashMap::new()
        };

        for (secret_addr, (expected_usage, note)) in &active_secrets {
            if urh_tasks.contains_key(secret_addr) {
                continue;
            }
            let (tx, rx) = oneshot::channel::<()>();
            urh_tasks.insert(secret_addr.clone(), tx);

            let rpc2 = rpc.clone();
            let ace2 = ace.clone();
            let secret = secret_addr.clone();
            let pke_dk = (*pke_dk_bytes).clone();
            let my = account_addr.clone();
            let shares2 = shares.clone();
            let expiry = expiry_queue.clone();
            let epoch = state.epoch;
            let expected_usage = *expected_usage;
            let note = note.clone();
            // eval_point at the time this share is being registered — sourced from
            // the just-observed `cur_nodes`. Stored with the share so future
            // requests (including stale-buffer-window ones after a committee
            // change) use the correct value.
            let eval_point = match my_eval_point {
                Some(e) => e,
                None => {
                    // Should not happen — we only enter this block when
                    // `in_cur_nodes` is true. Belt-and-suspenders.
                    wlog!(
                        "network-node: [urh] {} unexpected: in_cur_nodes but no eval_point",
                        secret_addr
                    );
                    continue;
                }
            };

            tokio::spawn(async move {
                match vss_common::reconstruct_share(&rpc2, &ace2, &secret, &my, &pke_dk).await {
                    Ok((scalar_le32, keypair_id, group_scheme)) => {
                        // Maintainer stays out of the t-IBE business — store the
                        // raw group_scheme plus on-chain usage policy; handler
                        // validates the request's primitive before deriving.
                        shares2.write().await.insert(
                            (keypair_id.clone(), epoch),
                            ShareEntry {
                                scalar_le32,
                                group_scheme,
                                expected_usage,
                                eval_point,
                                note,
                            },
                        );
                        wlog!(
                            "network-node: [urh] registered keypair_id={} epoch={} group_scheme={} expected_usage={} eval_point={}",
                            keypair_id, epoch, group_scheme, expected_usage, eval_point
                        );
                        let _ = rx.await;
                        let deadline = Instant::now() + Duration::from_secs(30);
                        expiry.lock().unwrap().push((deadline, keypair_id.clone(), epoch));
                        wlog!(
                            "network-node: [urh] scheduled eviction keypair_id={} epoch={} in 30s",
                            keypair_id, epoch
                        );
                    }
                    Err(e) => {
                        wlog!(
                            "network-node: [urh] reconstruct_share failed for {}: {:#}",
                            secret, e
                        );
                    }
                }
            });
            wlog!("network-node: started URH task for secret={}", secret_addr);
        }

        let stale_secrets: Vec<String> = urh_tasks
            .keys()
            .filter(|k| !active_secrets.contains_key(*k))
            .cloned()
            .collect();
        for k in stale_secrets {
            if let Some(tx) = urh_tasks.remove(&k) {
                let _ = tx.send(());
                wlog!("network-node: stopped URH task for secret={}", k);
            }
        }
    }
}

// ── Handler-only ─────────────────────────────────────────────────────────────

async fn run_handler(
    maintainer_url: String,
    pke_dk: String,
    port: u16,
    chain_rpc: ChainRpcConfig,
    max_concurrent: Option<usize>,
    reconstructor_pk_hex: Option<String>,
    ace_addr: String,
    ace_deployment_api: String,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<()> {
    wlog!(
        "network-node: starting handler-only (maintainer_url={})",
        maintainer_url
    );
    let reconstructor_pk = parse_reconstructor_pk(&reconstructor_pk_hex)?;
    let ace_addr = parse_ace_addr_opt(&ace_addr);
    // Fetch the ACE chain id for the reconstruction domain check (only when the
    // feature is on and an ACE fullnode URL was supplied).
    let recon_chain_id = if reconstructor_pk.is_some() && !ace_deployment_api.trim().is_empty() {
        fetch_ace_chain_id(&AptosRpc::new(ace_deployment_api)).await
    } else {
        None
    };
    let pke_dk_bytes: Arc<Vec<u8>> = {
        let raw = pke_dk.trim().trim_start_matches("0x");
        Arc::new(hex::decode(raw).map_err(|e| anyhow::anyhow!("pke_dk decode: {}", e))?)
    };
    let maintainer_url_for_pq = maintainer_url.clone();
    let remote = Arc::new(RemoteSecrets::new(maintainer_url.clone()));
    let max_concurrent_requests = resolve_max_concurrent(max_concurrent);
    let mut dependencies = vec![http_server::DependencyTarget::http_json(
        "maintainer_secrets_api",
        maintainer_url.clone(),
    )];
    dependencies.extend(http_server::chain_rpc_dependency_targets(&chain_rpc));
    let mut public_config = http_server::PublicNodeConfig::new("handler");
    public_config.user_server = Some(http_server::PublicServerConfig { port });
    public_config.max_concurrent_requests = Some(max_concurrent_requests);
    public_config.maintainer_url = Some(maintainer_url);
    let status = Arc::new(http_server::NodeStatus::new(public_config, dependencies));
    let state = http_server::AppState {
        provider: Arc::new(SecretsProvider::Remote(remote)),
        chain_rpc: Arc::new(chain_rpc),
        concurrency: Arc::new(Semaphore::new(max_concurrent_requests)),
        pke_dk_bytes,
        status,
        reconstructor_pk,
        ace_addr,
        chain_id: recon_chain_id,
    };
    if let Some(admin_port) = admin_status_port(port) {
        tokio::spawn(http_server::run_user_admin_server(admin_port, state.clone()));
    }
    // Peers pull PQ dealings and masked openings from the registered
    // (handler-facing) endpoint; handlers forward to the maintainer, which holds
    // the seeds and shares.
    let pq_proxy = pq::pq_router(pq::PqServeTarget::proxy_from_secrets_url(&maintainer_url_for_pq));
    tokio::spawn(http_server::run_user_server(port, state, Some(pq_proxy)));
    let _ = shutdown_rx.await;
    wlog!("network-node: handler shutdown signal received.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn shelby_private_beta_uses_chain_id_125() {
        let cfg = chain_rpc_config();
        assert_eq!(
            cfg.aptos_rpc_for_chain_id(125).unwrap().base_url,
            "https://shelby.example/v1"
        );
        assert!(cfg.aptos_rpc_for_chain_id(139).is_err());
    }

    #[test]
    fn shelbynet_uses_chain_id_119() {
        let cfg = chain_rpc_config();
        assert_eq!(
            cfg.aptos_rpc_for_chain_id(119).unwrap().base_url,
            "https://shelbynet.example/v1"
        );
    }

    fn test_sk(b: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[b; 32])
    }

    #[tokio::test]
    async fn state_store_absent_means_none() {
        assert!(open_state_store(None, &test_sk(1)).await.unwrap().is_none());
        assert!(open_state_store(Some("  "), &test_sk(1)).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn state_store_rejects_bad_url() {
        assert!(open_state_store(Some("ftp://x/y"), &test_sk(1)).await.is_err());
        assert!(open_state_store(Some("/no/scheme"), &test_sk(1)).await.is_err());
    }

    #[tokio::test]
    async fn state_store_file_backend_persists_and_is_bound_to_account_key() {
        let dir = std::env::temp_dir().join(format!("ace-nn-state-{}", uuid::Uuid::new_v4()));
        let url = format!("file://{}", dir.display());
        {
            let st = open_state_store(Some(&url), &test_sk(1)).await.unwrap().unwrap();
            st.put_epoch_seed(&[4u8; 32], &[9u8; 32]).await.unwrap();
        }
        let st = open_state_store(Some(&url), &test_sk(1)).await.unwrap().unwrap();
        assert_eq!(*st.get_epoch_seed(&[4u8; 32]).await.unwrap().unwrap(), [9u8; 32]);
        drop(st);
        // A different account key cannot open (decrypt) the same store.
        let err = open_state_store(Some(&url), &test_sk(2)).await.err().unwrap();
        assert!(format!("{err:#}").contains("account key changed"), "{err:#}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn admin_status_port_uses_reserved_offset() {
        assert_eq!(admin_status_port(8080), Some(9080));
        assert_eq!(admin_status_port(u16::MAX), None);
    }
}
