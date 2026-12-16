// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use super::reader::{ViewSource, V1_RECHECK};
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use vss_common::VersionedView;

/// BCS of a `StateViewV0`: epoch 3, two nodes, one PQ secret, an epoch change running.
fn v0_bytes() -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Ec(Option<u64>, [u8; 32], Vec<[u8; 32]>, u64);
    #[derive(serde::Serialize)]
    struct Secret([u8; 32], [u8; 32], u8, u64, String);
    #[derive(serde::Serialize)]
    struct V0(u64, u64, u64, Vec<[u8; 32]>, u64, Vec<Secret>, Vec<Option<u8>>, Option<Ec>);
    bcs::to_bytes(&V0(
        3,
        10,
        20,
        vec![[1; 32], [2; 32]],
        2,
        vec![Secret([5; 32], [6; 32], GROUP_SCHEME_NONE, 16, "pq".into())],
        vec![None, None, None],
        Some(Ec(None, [0xec; 32], vec![[1; 32], [3; 32]], 2)),
    ))
    .unwrap()
}

/// BCS of a `StateViewV1`: [`v0_bytes`], current `0xc1…`, no previous, the running epoch change
/// needs PQ keys and has not FAILED.
fn v1_bytes() -> Vec<u8> {
    let mut bytes = v0_bytes();
    bytes.extend_from_slice(&[0xc1; 32]);
    bytes.extend_from_slice(&[0u8; 32]);
    bytes.extend_from_slice(&[1, 0]);
    bytes
}

fn values(bytes: &[u8]) -> Vec<Value> {
    vec![Value::String(format!("0x{}", hex::encode(bytes)))]
}

/// A network contract with or without `state_view_v1_bcs`.
struct FakeContract {
    has_v1: AtomicBool,
    v1_fails: AtomicBool,
    ledger_version: Option<u64>,
    calls: Mutex<Vec<&'static str>>,
}

impl FakeContract {
    fn new(has_v1: bool, ledger_version: Option<u64>) -> Self {
        FakeContract { has_v1: has_v1.into(), v1_fails: false.into(), ledger_version, calls: Mutex::new(vec![]) }
    }

    fn take_calls(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

impl ViewSource for FakeContract {
    async fn view(&self, function: &str) -> anyhow::Result<VersionedView> {
        if function.ends_with("::network::state_view_v1_bcs") {
            self.calls.lock().unwrap().push("v1");
            if self.v1_fails.load(Ordering::SeqCst) {
                anyhow::bail!("view call failed: 503");
            }
            if !self.has_v1.load(Ordering::SeqCst) {
                return Ok(VersionedView::NoSuchFunction);
            }
            return Ok(VersionedView::Values(values(&v1_bytes()), self.ledger_version));
        }
        assert!(function.ends_with("::network::state_view_v0_bcs"), "{function}");
        self.calls.lock().unwrap().push("v0");
        Ok(VersionedView::Values(values(&v0_bytes()), self.ledger_version))
    }
}

/// `StateViewV1` is the `StateViewV0` bytes followed by two addresses and two bools; the
/// decoder is strict (no trailing bytes).
#[test]
fn state_view_v1_decodes_v0_prefix_and_pq_fields() {
    let mut bytes = v1_bytes();
    let obs = Snapshot::from_v1(&values(&bytes), Some(42)).unwrap().pq_observation().unwrap();
    assert_eq!((obs.ledger_version, obs.pq_current, obs.pq_previous), (Some(42), Some([0xc1; 32]), None));
    let ec = obs.epoch_change.unwrap();
    assert_eq!((ec.session, ec.nxt_nodes, ec.requires_pq_keys, ec.failed), ([0xec; 32], vec![[1; 32], [3; 32]], true, false));
    assert_eq!((obs.pq_secret_sessions, obs.pq_secrets), (vec![[5; 32]], vec![([6; 32], 16)]));
    bytes.push(0);
    assert!(Snapshot::from_v1(&values(&bytes), Some(42)).is_err(), "trailing byte");
}

#[tokio::test]
async fn v1_present_is_read_with_its_pq_fields() {
    let chain = FakeContract::new(true, Some(42));
    let mut reader = StateViewReader::default();
    let s = reader.fetch(&chain, "0xace", Instant::now()).await.unwrap();
    assert_eq!(chain.take_calls(), vec!["v1"]);
    assert_eq!((s.v0.epoch, s.v0.cur_nodes.len(), s.ledger_version), (3, 2, Some(42)));
    assert!(s.pq_observation().is_some());
}

/// A contract deployed before v1: the BLS state comes from v0 and PQ work is off; v1 is looked
/// for again after [`V1_RECHECK`] and used once the contract has it.
#[tokio::test]
async fn v1_missing_falls_back_to_v0_and_is_picked_up_after_the_upgrade() {
    let chain = FakeContract::new(false, Some(42));
    let mut reader = StateViewReader::default();
    let t0 = Instant::now();
    let s = reader.fetch(&chain, "0xace", t0).await.unwrap();
    assert_eq!(chain.take_calls(), vec!["v1", "v0"]);
    assert_eq!((s.v0.epoch, s.v0.cur_nodes.len(), s.ledger_version), (3, 2, Some(42)));
    assert!(s.pq.is_none() && s.pq_observation().is_none(), "PQ work off");

    reader.fetch(&chain, "0xace", t0 + Duration::from_secs(5)).await.unwrap();
    assert_eq!(chain.take_calls(), vec!["v0"], "within the recheck window: v0 only");

    chain.has_v1.store(true, Ordering::SeqCst);
    let s = reader.fetch(&chain, "0xace", t0 + V1_RECHECK).await.unwrap();
    assert_eq!(chain.take_calls(), vec!["v1"]);
    assert!(s.pq_observation().is_some(), "PQ work on after the upgrade");
    reader.fetch(&chain, "0xace", t0 + V1_RECHECK + Duration::from_secs(5)).await.unwrap();
    assert_eq!(chain.take_calls(), vec!["v1"]);
}

/// Any other v1 error fails the read (the loop skips the iteration); it is not a fallback.
#[tokio::test]
async fn other_v1_errors_fail_the_read() {
    let chain = FakeContract::new(true, Some(42));
    chain.v1_fails.store(true, Ordering::SeqCst);
    let mut reader = StateViewReader::default();
    assert!(reader.fetch(&chain, "0xace", Instant::now()).await.is_err());
    assert_eq!(chain.take_calls(), vec!["v1"]);
}

/// A response without a usable ledger version still yields the snapshot (the BLS loop runs on
/// it); only the PQ maintainer's erasure depends on the version.
#[tokio::test]
async fn snapshot_without_a_ledger_version_is_still_read() {
    for has_v1 in [true, false] {
        let chain = FakeContract::new(has_v1, None);
        let s = StateViewReader::default().fetch(&chain, "0xace", Instant::now()).await.unwrap();
        assert_eq!((s.v0.epoch, s.ledger_version), (3, None));
        assert_eq!(s.pq_observation().map(|o| o.ledger_version), has_v1.then_some(None));
    }
}
