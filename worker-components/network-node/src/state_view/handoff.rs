// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! BCS mirror of `ace::handoff::Handoff`, the state a version starts from (`core::handoff()`),
//! and the [`StateView`] it amounts to before the version is activated.

use super::view::{view_bytes, NodeView, SecretView, Snapshot, StateView};
use crate::pq::types::Addr;
use anyhow::{anyhow, ensure, Result};
use serde::Deserialize;
use vss_common::pke::EncryptionKey;

/// `ace::handoff::Handoff` (a Move enum: ULEB128 variant index, then the variant's fields).
#[derive(Debug, Deserialize)]
enum Handoff {
    V1 {
        epoch: u64,
        epoch_start_time_micros: u64,
        epoch_duration_micros: u64,
        nodes: Vec<Addr>,
        /// endpoints[i]: the endpoint nodes[i] registered with `epoch_change`, if it did.
        endpoints: Vec<Option<String>>,
        epoch_change: Addr,
        /// epoch_keys[i]: nodes[i]'s key registered with `epoch_change`, if it did.
        epoch_keys: Vec<Option<EncryptionKey>>,
        previous_epoch_change: Addr,
        secrets: Vec<SecretView>,
    },
}

impl Snapshot {
    /// The state `version` starts from, decoded from a `core::handoff()` result: the epoch,
    /// committee, keys and secrets the predecessor handed over, with no proposals and no running
    /// epoch change (what `version`'s own view shows right after `network::activate`).
    pub fn from_handoff(version: Addr, values: &[serde_json::Value], ledger_version: Option<u64>) -> Result<Self> {
        let bytes = view_bytes(values, "core::handoff")?;
        let handoff: Handoff = bcs::from_bytes(&bytes).map_err(|e| anyhow!("bcs decode Handoff: {}", e))?;
        let Handoff::V1 {
            epoch,
            epoch_start_time_micros,
            epoch_duration_micros,
            nodes,
            endpoints,
            epoch_change,
            epoch_keys,
            previous_epoch_change,
            secrets,
        } = handoff;
        ensure!(
            endpoints.len() == nodes.len() && epoch_keys.len() == nodes.len(),
            "malformed handoff: {} nodes, {} endpoints, {} epoch keys",
            nodes.len(),
            endpoints.len(),
            epoch_keys.len()
        );
        let nodes = nodes
            .into_iter()
            .zip(endpoints)
            .zip(epoch_keys)
            .map(|((addr, endpoint), epoch_key)| NodeView { addr, endpoint, epoch_key })
            .collect();
        let view = StateView {
            version,
            successor: [0u8; 32],
            epoch,
            epoch_start_time_micros,
            epoch_duration_micros,
            nodes,
            secrets,
            epoch_change,
            previous_epoch_change,
            proposals: Vec::new(),
            epoch_change_info: None,
        };
        Ok(Snapshot { view, ledger_version })
    }
}
