// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The per-protocol commands (`network-node pq-vss | pq-dkg | pq-dkr`): this node's part of one
//! PQ session, without a maintainer or an epoch change around it. The session names everything
//! the node needs: who the holders are, the key and endpoint of each. The node serves peer pulls
//! on its own port and keeps what it receives in its state store.

use crate::pq::{
    run_session, AptosPqChain, HttpTransport, NodeContext, PilviVss, PqConfig, PqServeTarget, SessionRun,
};
use crate::state_store::open_state_store;
use crate::wlog;
use anyhow::{anyhow, Context, Result};
use std::sync::Arc;
use tokio::sync::oneshot;
use vss_common::{normalize_account_addr, parse_ed25519_signing_key_hex, AptosRpc};

pub struct SessionConfig {
    pub ace_deployment_api: String,
    pub ace_deployment_apikey: Option<String>,
    pub ace_deployment_gaskey: Option<String>,
    pub account_addr: String,
    pub account_sk_hex: String,
    /// `--state-store <url>`.
    pub state_store: String,
    /// The session this node takes part in (a `pq_vss`, `pq_dkg` or `pq_dkr` object address).
    pub session: String,
    /// Port of the pull route; the endpoint the session lists for this node must reach it.
    pub serve_port: u16,
    /// 32-byte X-Wing seed (hex) of the key the session lists for this node. If absent, the key
    /// is the one the node's own epoch seed derives, as in a real epoch change.
    pub pke_seed_hex: Option<String>,
}

fn parse_seed(hex_str: &str) -> Result<[u8; 32]> {
    let b = hex::decode(hex_str.trim_start_matches("0x")).context("--pke-seed is not hex")?;
    b.as_slice().try_into().map_err(|_| anyhow!("--pke-seed must be 32 bytes"))
}

/// Run `kind` on the configured session until this node's duties are done, then keep serving
/// peers until `shutdown_rx` fires.
pub async fn run_session_command(cfg: SessionConfig, kind: SessionRun, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let rpc = AptosRpc::new_with_gas_key(
        cfg.ace_deployment_api.clone(),
        cfg.ace_deployment_apikey.clone(),
        cfg.ace_deployment_gaskey.clone(),
    );
    let sk = parse_ed25519_signing_key_hex(&cfg.account_sk_hex)?;
    let store = open_state_store(Some(&cfg.state_store)).await?.ok_or_else(|| anyhow!("--state-store is required"))?;
    let chain = Arc::new(AptosPqChain::new(rpc, &normalize_account_addr(&cfg.account_addr), sk.clone())?);
    let dk_override = match &cfg.pke_seed_hex {
        Some(h) => Some(vss_common::pke_xwing::keygen_from_seed(&parse_seed(h)?).1),
        None => None,
    };
    let node = Arc::new(NodeContext::new(
        chain,
        store,
        Arc::new(PilviVss),
        Arc::new(HttpTransport::new()),
        sk,
        PqConfig { dk_override, ..PqConfig::default() },
    ));

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", cfg.serve_port))
        .await
        .with_context(|| format!("bind port {}", cfg.serve_port))?;
    let app = crate::pq::pq_router(PqServeTarget::Local(node.clone()));
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            wlog!("pq session: server stopped: {e}");
        }
    });

    let id = crate::pq::types::parse_addr(&cfg.session)?;
    wlog!("pq session: running {:?} of {} (serving pulls on port {})", kind, cfg.session, cfg.serve_port);
    let mut shutdown_rx = shutdown_rx;
    tokio::select! {
        r = run_session(&node, kind, id) => r?,
        _ = &mut shutdown_rx => return Ok(()),
    }
    wlog!("pq session: done with {}; still serving peers", cfg.session);
    let _ = shutdown_rx.await;
    Ok(())
}
