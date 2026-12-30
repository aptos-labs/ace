// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! [`StateViewReader`]: one [`Reading`] per maintainer iteration (module docs).

use super::Snapshot;
use crate::pq::types::{addr_hex, parse_addr, Addr};
use anyhow::{anyhow, Context, Result};
use vss_common::{AptosRpc, VersionedView};

/// Where view results come from: the Aptos REST API, or a fake in tests.
pub(crate) trait ViewSource {
    async fn view(&self, function: &str) -> Result<VersionedView>;
}

impl ViewSource for AptosRpc {
    async fn view(&self, function: &str) -> Result<VersionedView> {
        self.call_view_versioned(function, &[]).await
    }
}

/// What one maintainer iteration reads.
#[derive(Debug)]
pub(crate) struct Reading {
    /// The current version's state; while it is not activated, the state it starts from (the
    /// handoff in the core). `snapshot.version()` is the current version either way.
    pub snapshot: Snapshot,
    /// Whether the current version is activated.
    pub active: bool,
    /// The version the node's other reads (endpoints) go to: the current one once it is
    /// activated, before that the last activated version this process read (`None`: none).
    pub read_version: Option<Addr>,
}

/// Reads the network state through the core at `core` (module docs).
pub(crate) struct StateViewReader {
    core: String,
    /// The last activated version read.
    last_active: Option<Addr>,
}

impl StateViewReader {
    pub fn new(core: &str) -> Self {
        StateViewReader { core: core.to_string(), last_active: None }
    }

    /// One reading: `core::current()`, then that version's state, or its handoff if it is not
    /// activated yet.
    pub async fn fetch(&mut self, src: &impl ViewSource) -> Result<Reading> {
        let current = self.current(src).await?;
        let version = addr_hex(&current);
        let read = src.view(&format!("{version}::network::state_view_bcs")).await;
        match read {
            Ok(VersionedView::Values(values, ledger_version)) => {
                let snapshot = Snapshot::decode(&values, ledger_version)?;
                self.last_active = Some(current);
                Ok(Reading { snapshot, active: true, read_version: Some(current) })
            }
            Ok(VersionedView::NoSuchFunction) => Err(anyhow!("version {version} has no network::state_view_bcs")),
            Err(e) => {
                if is_active(src, &version).await? {
                    return Err(e.context(format!("read {version}::network::state_view_bcs")));
                }
                let snapshot = self.handoff(src, current).await?;
                Ok(Reading { snapshot, active: false, read_version: self.last_active })
            }
        }
    }

    async fn current(&self, src: &impl ViewSource) -> Result<Addr> {
        let function = format!("{}::core::current", self.core);
        match src.view(&function).await? {
            VersionedView::Values(values, _) => {
                let s = values.first().and_then(|v| v.as_str()).ok_or_else(|| anyhow!("expected an address in the {function} result"))?;
                parse_addr(s)
            }
            VersionedView::NoSuchFunction => Err(anyhow!(
                "{} has no core::current view: --ace-deployment-addr must be the deployment's core address",
                self.core
            )),
        }
    }

    async fn handoff(&self, src: &impl ViewSource, version: Addr) -> Result<Snapshot> {
        let function = format!("{}::core::handoff", self.core);
        match src.view(&function).await? {
            VersionedView::Values(values, ledger_version) => Snapshot::from_handoff(version, &values, ledger_version),
            VersionedView::NoSuchFunction => Err(anyhow!("{} has no core::handoff view", self.core)),
        }
    }
}

/// `<version>::network::is_active()`.
async fn is_active(src: &impl ViewSource, version: &str) -> Result<bool> {
    let function = format!("{version}::network::is_active");
    match src.view(&function).await.with_context(|| format!("read {function}"))? {
        VersionedView::Values(values, _) => values.first().and_then(|v| v.as_bool()).ok_or_else(|| anyhow!("expected a bool in the {function} result")),
        VersionedView::NoSuchFunction => Err(anyhow!("version {version} has no network::is_active")),
    }
}
