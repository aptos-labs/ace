// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Which state view the maintainer loop reads. `network::state_view_v1_bcs` when the network
//! contract has it. On a contract deployed before v1 (the node's "could not find view function"
//! answer, [`VersionedView::NoSuchFunction`]) it reads `network::state_view_v0_bcs`: the BLS
//! loop runs as in v5 and PQ work is off. Such a node looks for v1 again every [`V1_RECHECK`],
//! so it picks v1 up after the contract upgrade without a restart. Any other error of the v1
//! read fails the read (the loop skips the iteration).

use super::Snapshot;
use crate::wlog;
use anyhow::{anyhow, Result};
use std::time::{Duration, Instant};
use vss_common::{AptosRpc, VersionedView};

/// How long a node that found no `state_view_v1_bcs` reads `state_view_v0_bcs` before it
/// looks for v1 again.
pub(crate) const V1_RECHECK: Duration = Duration::from_secs(60);

/// Where view results come from: the Aptos REST API, or a fake in tests.
pub(crate) trait ViewSource {
    async fn view(&self, function: &str) -> Result<VersionedView>;
}

impl ViewSource for AptosRpc {
    async fn view(&self, function: &str) -> Result<VersionedView> {
        self.call_view_versioned(function, &[]).await
    }
}

/// Reads one snapshot per maintainer iteration (module docs).
#[derive(Default)]
pub(crate) struct StateViewReader {
    /// Set while the contract has no v1 view: read v0 until then, then look for v1 again.
    v0_until: Option<Instant>,
}

impl StateViewReader {
    /// One snapshot of the network contract at `ace`, read at time `now`.
    pub async fn fetch(&mut self, src: &impl ViewSource, ace: &str, now: Instant) -> Result<Snapshot> {
        if self.v0_until.is_none_or(|t| now >= t) {
            match src.view(&format!("{}::network::state_view_v1_bcs", ace)).await? {
                VersionedView::Values(values, version) => {
                    if self.v0_until.take().is_some() {
                        wlog!("network-node: the network contract now has state_view_v1_bcs: reading it, PQ work on");
                    }
                    return Snapshot::from_v1(&values, version);
                }
                VersionedView::NoSuchFunction => {
                    if self.v0_until.is_none() {
                        wlog!(
                            "network-node: the network contract has no state_view_v1_bcs: reading state_view_v0_bcs, PQ work off (looking for v1 again every {} s)",
                            V1_RECHECK.as_secs()
                        );
                    }
                    self.v0_until = Some(now + V1_RECHECK);
                }
            }
        }
        match src.view(&format!("{}::network::state_view_v0_bcs", ace)).await? {
            VersionedView::Values(values, version) => Snapshot::from_v0(&values, version),
            VersionedView::NoSuchFunction => Err(anyhow!("the network contract has no state_view_v0_bcs")),
        }
    }
}
