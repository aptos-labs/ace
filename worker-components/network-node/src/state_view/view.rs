// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! BCS mirror of `network_view::StateView` and what the maintainer derives from it.

use crate::pq::types::Addr;
use crate::pq::{NetworkObservation, RunningEpochChange};
use anyhow::{anyhow, Result};
use serde::Deserialize;
use vss_common::pke::EncryptionKey;

/// `network_view::NodeView`.
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub(crate) struct NodeView {
    pub addr: Addr,
    /// The endpoint the node registered with the epoch's epoch change, if it did.
    pub endpoint: Option<String>,
    /// The key the node registered with the epoch's epoch change (its request-envelope key).
    pub epoch_key: Option<EncryptionKey>,
}

/// `secret_usage::SecretRequest`.
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub(crate) struct SecretRequestView {
    pub expected_usage: u64,
    pub note: String,
}

/// `epoch_spec::EpochSpec` (a Move enum: ULEB128 variant index, then the variant's fields).
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub(crate) enum EpochSpec {
    V1 {
        version: Addr,
        nodes: Vec<Addr>,
        epoch_duration_secs: u64,
        secrets_to_retain: Vec<Addr>,
        new_secrets: Vec<SecretRequestView>,
    },
}

/// `network_view::ProposalView`.
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub(crate) struct ProposalView {
    pub epoch_spec: EpochSpec,
    pub description: String,
    pub target_epoch: u64,
    pub voting_session: Addr,
    pub votes: Vec<bool>,
    pub voting_passed: bool,
}

/// `secret_usage::Secret`.
#[allow(dead_code)]
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct SecretView {
    pub keypair_id: Addr,
    /// The session whose output the current committee holds.
    pub session: Addr,
    pub expected_usage: u64,
    pub note: String,
}

/// `network_view::EpochChangeView`.
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub(crate) struct EpochChangeView {
    pub triggering_proposal_idx: Option<u64>,
    pub session_addr: Addr,
    pub nxt_nodes: Vec<Addr>,
    /// The version that runs the network after this epoch change.
    pub next_version: Addr,
    pub failed: bool,
}

/// `network_view::StateView`.
#[derive(Debug, Deserialize)]
pub(crate) struct StateView {
    /// The version the view is of.
    pub version: Addr,
    /// The version this one handed over to; zero while this one runs the network.
    pub successor: Addr,
    pub epoch: u64,
    pub epoch_start_time_micros: u64,
    pub epoch_duration_micros: u64,
    pub nodes: Vec<NodeView>,
    pub secrets: Vec<SecretView>,
    /// The epoch change that set up the epoch (zero: none).
    pub epoch_change: Addr,
    /// `epoch_change` of the previous epoch (zero: none).
    pub previous_epoch_change: Addr,
    pub proposals: Vec<Option<ProposalView>>,
    pub epoch_change_info: Option<EpochChangeView>,
}

/// One network-state snapshot.
#[derive(Debug)]
pub(crate) struct Snapshot {
    pub view: StateView,
    /// The ledger version it was read at (`X-Aptos-Ledger-Version`); `None` if the response had
    /// no usable header.
    pub ledger_version: Option<u64>,
}

fn non_zero(a: Addr) -> Option<Addr> {
    (a != [0u8; 32]).then_some(a)
}

/// The bytes of a `vector<u8>` view result (a hex string).
pub(crate) fn view_bytes(values: &[serde_json::Value], function: &str) -> Result<Vec<u8>> {
    let hex = values
        .first()
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("expected a hex string in the {function} result"))?;
    Ok(hex::decode(hex.trim_start_matches("0x"))?)
}

impl Snapshot {
    /// Decode a `network::state_view_bcs` result. Strict: no trailing bytes.
    pub fn decode(values: &[serde_json::Value], ledger_version: Option<u64>) -> Result<Self> {
        let bytes = view_bytes(values, "state_view_bcs")?;
        let view = bcs::from_bytes(&bytes).map_err(|e| anyhow!("bcs decode StateView: {}", e))?;
        Ok(Snapshot { view, ledger_version })
    }

    /// The version the snapshot is of.
    pub fn version(&self) -> Addr {
        self.view.version
    }

    /// The version this one handed over to, if it did.
    pub fn successor(&self) -> Option<Addr> {
        non_zero(self.view.successor)
    }

    pub fn cur_nodes(&self) -> Vec<Addr> {
        self.view.nodes.iter().map(|n| n.addr).collect()
    }

    /// What the PQ node reads from the snapshot.
    pub fn pq_observation(&self) -> NetworkObservation {
        let v = &self.view;
        NetworkObservation {
            epoch: v.epoch,
            ledger_version: self.ledger_version,
            cur_nodes: self.cur_nodes(),
            epoch_change: v.epoch_change_info.as_ref().map(|i| RunningEpochChange {
                session: i.session_addr,
                nxt_nodes: i.nxt_nodes.clone(),
                failed: i.failed,
            }),
            pq_current: non_zero(v.epoch_change),
            pq_previous: non_zero(v.previous_epoch_change),
            pq_secret_sessions: v.secrets.iter().map(|s| s.session).collect(),
            pq_secrets: v.secrets.iter().map(|s| (s.keypair_id, s.expected_usage)).collect(),
        }
    }

    /// Whether `network::touch` has something to do at `now_micros`: an epoch change runs, the
    /// epoch is over, or a proposal passed.
    pub fn touch_due(&self, now_micros: u64) -> bool {
        let v = &self.view;
        let epoch_over = now_micros >= v.epoch_start_time_micros.saturating_add(v.epoch_duration_micros);
        let passed = v.proposals.iter().any(|p| p.as_ref().is_some_and(|p| p.voting_passed));
        v.epoch_change_info.is_some() || epoch_over || passed
    }
}
