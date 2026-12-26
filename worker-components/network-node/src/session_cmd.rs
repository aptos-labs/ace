// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The per-protocol commands that serve peers (`network-node pq-vss-dealer | pq-dkg | pq-dkr`):
//! this node's part of one PQ session, without a maintainer or an epoch change around it. The
//! session names everything the node needs: who the holders are, the key and endpoint of each.
//! The node serves peer pulls on its own port and keeps what it receives in its state store.
//! (The VSS recipient serves nobody: `network-node pq-vss-recipient`, [`crate::pq::recipient`].)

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
    /// The address the ACE packages are published at.
    pub ace_contract: String,
    pub account_addr: String,
    pub account_sk_hex: String,
    /// `--state-store <url>`.
    pub state_store: String,
    /// The session this node takes part in (a `pq_vss`, `pq_dkg` or `pq_dkr` object address).
    pub session: String,
    /// Port of the pull route; the endpoint the session lists for this node must reach it.
    pub serve_port: u16,
    /// The wire form of the decryption key of the key the session lists for this node, hex
    /// (`pke.DecryptionKey.toBytes()`). Only the DKG and DKR commands take it; the VSS dealer
    /// decrypts nothing.
    pub pke_dk_hex: Option<String>,
}

/// Run `kind` on the configured session until this node's duties are done, then keep serving
/// peers until `shutdown_rx` fires.
pub async fn run_session_command(cfg: SessionConfig, kind: SessionRun, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let rpc = AptosRpc::new_with_gas_key(
        cfg.ace_deployment_api.clone(),
        cfg.ace_deployment_apikey.clone(),
        None,
    );
    let sk = parse_ed25519_signing_key_hex(&cfg.account_sk_hex)?;
    let store = open_state_store(Some(&cfg.state_store)).await?.ok_or_else(|| anyhow!("--state-store is required"))?;
    let ace = crate::pq::types::parse_addr(&normalize_account_addr(&cfg.ace_contract))?;
    let chain = Arc::new(AptosPqChain::new(rpc, &normalize_account_addr(&cfg.account_addr), sk.clone())?.pinned_to(ace));
    let dk_override = match &cfg.pke_dk_hex {
        Some(h) => Some(crate::pq::keys::xwing_dk_from_wire_hex(h)?),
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
