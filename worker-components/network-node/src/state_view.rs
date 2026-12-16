// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The maintainer loop's one network-state read per iteration: `network::state_view_v1_bcs`
//! (`StateViewV0` followed by the PQ epoch changes; wire-formats.md §7), with the ledger version
//! it was read at. Every network-level decision of the iteration (touch, epoch-change workers,
//! URH, the PQ node) is made from it.

use crate::pq::{NetworkObservation, RunningEpochChange};
use crate::secret_usage::GROUP_SCHEME_NONE;
use anyhow::{anyhow, Result};
use vss_common::AptosRpc;

#[allow(dead_code)]
#[derive(serde::Deserialize)]
pub(crate) struct BcsSecretRequest {
    pub expected_usage: u64,
    pub note: String,
}

#[allow(dead_code)]
#[derive(serde::Deserialize)]
pub(crate) struct BcsProposedEpochConfig {
    pub nodes: Vec<[u8; 32]>,
    pub threshold: u64,
    pub epoch_duration_micros: u64,
    pub secrets_to_retain: Vec<[u8; 32]>,
    pub new_secrets: Vec<BcsSecretRequest>,
    pub description: String,
    pub target_epoch: u64,
}

#[allow(dead_code)]
#[derive(serde::Deserialize)]
pub(crate) struct BcsProposalView {
    pub proposal: BcsProposedEpochConfig,
    pub voting_session: [u8; 32],
    pub votes: Vec<bool>,
    pub voting_passed: bool,
}

#[derive(serde::Deserialize)]
pub(crate) struct BcsEpochChangeView {
    #[allow(dead_code)]
    pub triggering_proposal_idx: Option<u64>,
    pub session_addr: [u8; 32],
    pub nxt_nodes: Vec<[u8; 32]>,
    #[allow(dead_code)]
    pub nxt_threshold: u64,
}

#[allow(dead_code)]
#[derive(serde::Deserialize)]
pub(crate) struct BcsSecretInfo {
    pub current_session: [u8; 32],
    pub keypair_id: [u8; 32],
    pub scheme: u8,
    pub expected_usage: u64,
    pub note: String,
}

/// BCS mirror of `ace::network::StateViewV0`.
#[derive(serde::Deserialize)]
pub(crate) struct BcsStateViewV0 {
    pub epoch: u64,
    pub epoch_start_time_micros: u64,
    pub epoch_duration_micros: u64,
    pub cur_nodes: Vec<[u8; 32]>,
    #[allow(dead_code)]
    pub cur_threshold: u64,
    pub secrets: Vec<BcsSecretInfo>,
    pub proposals: Vec<Option<BcsProposalView>>,
    pub epoch_change_info: Option<BcsEpochChangeView>,
}

/// BCS mirror of `ace::network::StateViewV1`.
#[derive(serde::Deserialize)]
pub(crate) struct BcsStateViewV1 {
    pub v0: BcsStateViewV0,
    /// `@0x0`: none.
    pub pq_current_epoch_change: [u8; 32],
    /// `@0x0`: none.
    pub pq_previous_epoch_change: [u8; 32],
    /// False when no epoch change runs.
    pub epoch_change_requires_pq_keys: bool,
    /// False when no epoch change runs.
    pub epoch_change_failed: bool,
}

/// One `network::state_view_v1_bcs` snapshot and the ledger version it was read at (`None` if
/// the response had no usable `X-Aptos-Ledger-Version` header).
pub(crate) struct Snapshot {
    pub view: BcsStateViewV1,
    pub ledger_version: Option<u64>,
}

pub(crate) async fn fetch_state_view_v1(rpc: &AptosRpc, ace: &str) -> Result<Snapshot> {
    let (result, ledger_version) = rpc
        .call_view_with_ledger_version(&format!("{}::network::state_view_v1_bcs", ace), &[])
        .await?;
    let hex = result
        .first()
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("expected string in state_view_v1_bcs result"))?;
    let bytes = hex::decode(hex.trim_start_matches("0x"))?;
    let view = bcs::from_bytes(&bytes).map_err(|e| anyhow!("bcs decode StateViewV1: {}", e))?;
    Ok(Snapshot { view, ledger_version })
}

fn non_zero(a: [u8; 32]) -> Option<[u8; 32]> {
    (a != [0u8; 32]).then_some(a)
}

impl Snapshot {
    /// What the PQ node reads from the snapshot.
    pub fn pq_observation(&self) -> NetworkObservation {
        let v = &self.view;
        let pq_secrets = || v.v0.secrets.iter().filter(|s| s.scheme == GROUP_SCHEME_NONE);
        NetworkObservation {
            ledger_version: self.ledger_version,
            cur_nodes: v.v0.cur_nodes.clone(),
            epoch_change: v.v0.epoch_change_info.as_ref().map(|i| RunningEpochChange {
                session: i.session_addr,
                nxt_nodes: i.nxt_nodes.clone(),
                requires_pq_keys: v.epoch_change_requires_pq_keys,
                failed: v.epoch_change_failed,
            }),
            pq_current: non_zero(v.pq_current_epoch_change),
            pq_previous: non_zero(v.pq_previous_epoch_change),
            pq_secret_sessions: pq_secrets().map(|s| s.current_session).collect(),
            pq_secrets: pq_secrets().map(|s| (s.keypair_id, s.expected_usage)).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `StateViewV1` is the `StateViewV0` bytes followed by two addresses and two bools; the
    /// decoder is strict (no trailing bytes).
    #[test]
    fn state_view_v1_decodes_v0_prefix_and_pq_fields() {
        #[derive(serde::Serialize)]
        struct Ec(Option<u64>, [u8; 32], Vec<[u8; 32]>, u64);
        #[derive(serde::Serialize)]
        struct Secret([u8; 32], [u8; 32], u8, u64, String);
        #[derive(serde::Serialize)]
        struct V0(u64, u64, u64, Vec<[u8; 32]>, u64, Vec<Secret>, Vec<Option<u8>>, Option<Ec>);
        let v0 = V0(
            3,
            10,
            20,
            vec![[1; 32], [2; 32]],
            2,
            vec![Secret([5; 32], [6; 32], GROUP_SCHEME_NONE, 16, "pq".into())],
            vec![None, None, None],
            Some(Ec(None, [0xec; 32], vec![[1; 32], [3; 32]], 2)),
        );
        let mut bytes = bcs::to_bytes(&v0).unwrap();
        bytes.extend_from_slice(&[0xc1; 32]);
        bytes.extend_from_slice(&[0u8; 32]);
        bytes.extend_from_slice(&[1, 0]);
        let view: BcsStateViewV1 = bcs::from_bytes(&bytes).unwrap();
        let obs = Snapshot { view, ledger_version: Some(42) }.pq_observation();
        assert_eq!((obs.ledger_version, obs.pq_current, obs.pq_previous), (Some(42), Some([0xc1; 32]), None));
        let ec = obs.epoch_change.unwrap();
        assert_eq!((ec.session, ec.nxt_nodes, ec.requires_pq_keys, ec.failed), ([0xec; 32], vec![[1; 32], [3; 32]], true, false));
        assert_eq!((obs.pq_secret_sessions, obs.pq_secrets), (vec![[5; 32]], vec![([6; 32], 16)]));
        bytes.push(0);
        assert!(bcs::from_bytes::<BcsStateViewV1>(&bytes).is_err(), "trailing byte");
    }
}
