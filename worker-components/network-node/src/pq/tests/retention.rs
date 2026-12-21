// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Erasure decided locally from one network snapshot, guarded by ledger versions
//! (`pq/retention.rs`, protocols.md §6.5): a snapshot older than the one a node learned of an
//! epoch change from never erases it, also after a restart; a FAILED attempt and the previous
//! epoch change after the buffer window are erased; a snapshot without a ledger version erases
//! nothing.

use super::super::maintainer::{NetworkObservation, RunningEpochChange};
use super::*;

/// A snapshot that shows `running` (FAILED or not), with `current` and `previous`.
fn snapshot(current: Option<Addr>, previous: Option<Addr>, running: Option<Addr>, failed: bool) -> ShownEpochChanges {
    ShownEpochChanges { current, previous, running, running_failed: failed }
}

/// Node 0 of a one-node harness holds the epoch seed of attempt `ec`, learned at `version`.
async fn holding(version: u64) -> (Harness, Addr) {
    let h = Harness::new(1).await;
    let ec = begin_attempt_at(&h, &[0], version).await;
    assert!(holds_attempt(&h, 0, &ec).await);
    (h, ec)
}

#[tokio::test]
async fn stale_snapshot_never_erases_a_running_attempt() {
    let (h, ec) = holding(100).await;
    let none = ShownEpochChanges::default();
    let other = h.world.new_epoch_change();
    // Older snapshots: before the attempt started (nothing running, or an earlier attempt).
    for (shown, version) in [(none, 0), (none, 99), (snapshot(None, None, Some(other), true), 99)] {
        assert!(erase_pass(&h, 0, &shown, version).await.is_empty(), "{shown:?} at {version}");
    }
    // Snapshots at least as new show it running (not FAILED).
    for version in [100, 1_000] {
        assert!(erase_pass(&h, 0, &snapshot(None, None, Some(ec), false), version).await.is_empty());
    }
    assert!(holds_attempt(&h, 0, &ec).await);
}

#[tokio::test]
async fn failed_attempt_is_erased() {
    let (h, ec) = holding(100).await;
    assert_eq!(erase_pass(&h, 0, &snapshot(None, None, Some(ec), true), 150).await, vec![ec]);
    assert!(!holds_attempt(&h, 0, &ec).await);
    // After the rollback the next attempt runs; nothing is left to erase.
    let next = h.world.new_epoch_change();
    assert!(erase_pass(&h, 0, &snapshot(None, None, Some(next), false), 160).await.is_empty());
}

#[tokio::test]
async fn previous_is_erased_after_the_buffer_window() {
    let (h, prev) = holding(100).await;
    let cur = begin_attempt_at(&h, &[0], 200).await;
    let shown = snapshot(Some(cur), Some(prev), None, false);
    let node = &h.nodes[0].node;
    let store = node.store_for_testing();
    assert!(erase_unneeded(node, store, &shown, Some(300), false).await.is_empty(), "within the window");
    assert_eq!(erase_unneeded(node, store, &shown, Some(300), true).await, vec![prev]);
    assert!(!holds_attempt(&h, 0, &prev).await && holds_attempt(&h, 0, &cur).await);
    // Two epochs later `cur` is neither current nor previous: erased.
    assert_eq!(erase_unneeded(node, store, &ShownEpochChanges::default(), Some(400), false).await, vec![cur]);
}

/// The stored ledger version survives a restart: a stale first snapshot after the restart keeps
/// the attempt, and learning of it again does not move its version.
#[tokio::test]
async fn restart_keeps_stored_ledger_versions() {
    let (mut h, ec) = holding(100).await;
    h.restart(0).await;
    let store = h.nodes[0].node.store_for_testing();
    assert_eq!(store.get_ledger_version(&ec).await.unwrap(), Some(100));
    let none = ShownEpochChanges::default();
    assert!(erase_pass(&h, 0, &none, 90).await.is_empty());
    learn(&h, &[0], &ec, 150).await;
    assert_eq!(store.get_ledger_version(&ec).await.unwrap(), Some(100), "never overwritten");
    assert_eq!(erase_pass(&h, 0, &none, 120).await, vec![ec]);
    assert_eq!(store.get_ledger_version(&ec).await.unwrap(), None, "erased with the attempt");
}

/// Material stored without a ledger version is decided by any snapshot.
#[tokio::test]
async fn material_without_a_ledger_version_is_decided_by_any_snapshot() {
    let h = Harness::new(1).await;
    let ec = begin_attempt(&h, &[0]).await;
    assert!(erase_pass(&h, 0, &snapshot(None, None, Some(ec), false), 1).await.is_empty());
    assert_eq!(erase_pass(&h, 0, &ShownEpochChanges::default(), 0).await, vec![ec]);
}

/// A snapshot without a ledger version (no usable `X-Aptos-Ledger-Version` header) is used, but
/// records no version and erases nothing, not even what it shows FAILED; the next versioned
/// snapshot records and decides as usual.
#[tokio::test]
async fn snapshot_without_a_ledger_version_erases_and_records_nothing() {
    let (h, ec) = holding(100).await;
    let (node, guard) = (&h.nodes[0].node, SnapshotGuard::default());
    let store = node.store_for_testing();
    assert_eq!(guard.admit(Some(100)), Ok(()));
    assert_eq!(guard.admit(None), Ok(()), "used");
    assert_eq!(guard.admit(None), Ok(()), "used (logged once)");
    let next = h.world.new_epoch_change();
    guard.record_all(store, &[next], None).await.unwrap();
    assert_eq!(store.get_ledger_version(&next).await.unwrap(), None, "no version recorded");
    let failed = snapshot(None, None, Some(ec), true);
    assert!(erase_unneeded(node, store, &failed, None, true).await.is_empty(), "nothing erased");
    assert!(holds_attempt(&h, 0, &ec).await);
    guard.record_all(store, &[next], Some(160)).await.unwrap();
    assert_eq!(store.get_ledger_version(&next).await.unwrap(), Some(160));
    assert_eq!(erase_unneeded(node, store, &failed, Some(150), false).await, vec![ec]);
}

/// A snapshot whose committee is `cur_node` alone.
fn observation(cur_node: Addr, running: Option<RunningEpochChange>, current: Option<Addr>, pq_secrets: bool) -> NetworkObservation {
    NetworkObservation {
        epoch: 10,
        ledger_version: Some(7),
        cur_nodes: vec![cur_node],
        epoch_change: running,
        pq_current: current,
        pq_previous: None,
        pq_secret_sessions: if pq_secrets { vec![[0x51; 32]] } else { vec![] },
        pq_secrets: vec![],
    }
}

/// Which epoch changes the maintainer stores a ledger version for before handing them over.
#[test]
fn handed_epoch_changes_are_those_the_node_may_store_material_for() {
    let (me, other, a, c) = ([1u8; 32], [2u8; 32], [0xa1; 32], [0xc1; 32]);
    let none: Vec<Addr> = vec![];
    let running = |requires_pq_keys, failed, nxt: Addr| {
        Some(RunningEpochChange { session: a, nxt_nodes: vec![nxt], requires_pq_keys, failed })
    };
    assert_eq!(observation(me, running(true, false, me), Some(c), true).handed_epoch_changes(&me), vec![a, c]);
    assert_eq!(observation(me, running(true, true, me), Some(c), false).handed_epoch_changes(&me), none);
    assert_eq!(observation(me, running(false, false, me), None, false).handed_epoch_changes(&me), none);
    // Only in the new committee, or only in the old one.
    assert_eq!(observation(other, running(true, false, me), None, false).handed_epoch_changes(&me), vec![a]);
    assert_eq!(observation(me, running(true, false, other), None, false).handed_epoch_changes(&me), vec![a]);
    assert_eq!(observation(other, running(true, false, other), Some(c), true).handed_epoch_changes(&me), none);
}
