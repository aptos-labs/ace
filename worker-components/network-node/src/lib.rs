// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Supervisor for one ACE node: post-quantum threshold-PRF secrets (`pq`) and the requests
//! against them (`http_server`).
//!
//! Three deployment modes ([`Mode`]):
//!
//! * `Monolith` (default): one process maintains the network and its secrets and serves user
//!   requests (`POST /` on `port`).
//! * `Maintainer`: maintenance only. It serves what its protocols have for the other nodes (and
//!   its health and status) on the **peer port**: the node's peer endpoint
//!   (`maintainer_data_server`).
//! * `Handler`: user requests only, on the **user port**: the node's user endpoint. No chain
//!   account and no network reads; it answers from the epoch keys and PQ shares in the state
//!   store, which the maintainer's protocols write (`secrets`).
//!
//! A monolith runs both, on two ports. The two share nothing but the state store
//! (`--state-store`, a backend several processes, on one machine or several, can open). That
//! lets the maintainer remain a `min/max=1` singleton while handlers scale out behind a load
//! balancer.
//!
//! The maintainer holds only the deployment's core address (`--ace-deployment-addr`). Every
//! iteration it reads the version that runs the network and its state (`state_view`), activates
//! a new version after a handover, and touches the network in its rotating slot. With a
//! persistent state store (`--state-store <url>`) it also runs the PQ node ([`pq::PqMaintainer`]): per-epoch-change X-Wing
//! keys and PQ DKG/DKR roles, serving peers what they pull on the peer port. Without a state
//! store the node holds no secrets and serves no requests successfully.

mod capacity;
mod config;
mod handler;
mod http_server;
mod maintainer;
pub mod maintainer_data_server;
pub mod pq;
mod secret_usage;
pub mod secrets;
mod state_store;
mod state_view;
pub mod verify;

pub use config::{ChainRpcConfig, HandlerLocalConfig, MaintainerConfig, Mode};
pub use state_store::open_state_store;

use anyhow::Result;
use tokio::sync::oneshot;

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

/// Run one node in `mode` until `shutdown_rx` fires.
pub async fn run(mode: Mode, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    match mode {
        Mode::Monolith { maintainer, handler } => {
            maintainer::run_with_maintainer(maintainer, handler, shutdown_rx).await
        }
        Mode::Maintainer { maintainer } => maintainer::run_with_maintainer(maintainer, None, shutdown_rx).await,
        Mode::Handler { state_store, port, chain_rpc, max_concurrent } => {
            handler::run_handler(state_store, port, chain_rpc, max_concurrent, shutdown_rx).await
        }
    }
}
