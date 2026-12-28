// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Which epoch changes' material a node keeps (protocols.md §6.5), decided locally from one
//! `network::state_view_bcs` snapshot, and the guard against stale snapshots.
//!
//! An epoch change's life is one-way: running → FAILED (final), or running → DONE → current →
//! previous → gone. It never comes back, so a snapshot decides correctly about an epoch change
//! as long as it is not older than the snapshot from which the node learned of it. Reads may go
//! through a load balancer, so a later read can return an older snapshot; every view response
//! carries its ledger version, and the node uses it twice:
//!
//! - it never acts on a snapshot older than the newest one it has already used
//!   ([`SnapshotGuard::admit`]);
//! - before it stores any material for an epoch change, it stores the ledger version of the
//!   snapshot that showed it, next to that material ([`SnapshotGuard::record`]); it erases the
//!   epoch change only on a snapshot at least that new ([`erase_unneeded`]), also after a
//!   restart.
//!
//! A response without a usable ledger version cannot be ordered: the node still uses the
//! snapshot, but erases nothing on it and records no version from it ([`SnapshotGuard::admit`]).

use super::shares;
use super::types::{addr_hex, Addr};
use crate::wlog;
use ace_state_store::{epoch_change_hex, EpochIndex, PqState};
use anyhow::Result;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// The PQ epoch changes one snapshot shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShownEpochChanges {
    /// The epoch change that set up the current epoch (`None`: no PQ epoch change did).
    pub current: Option<Addr>,
    /// The one that set up the epoch before it.
    pub previous: Option<Addr>,
    /// The running epoch change (`None`: none runs).
    pub running: Option<Addr>,
    /// Whether the running epoch change has FAILED.
    pub running_failed: bool,
}

/// Whether this node still needs what it stores for epoch change `ec`, as far as `shown` tells;
/// `buffer_passed`: the buffer window has passed since this node first saw `shown`'s (current,
/// previous) pair.
///
/// - current (this epoch's key and shares): needed;
/// - running: needed unless it FAILED;
/// - previous: needed until the buffer window has passed;
/// - anything else (FAILED and rolled back, older than previous): not needed.
pub fn needed(ec: &Addr, shown: &ShownEpochChanges, buffer_passed: bool) -> bool {
    if shown.current.as_ref() == Some(ec) {
        return true;
    }
    if shown.running.as_ref() == Some(ec) {
        return !shown.running_failed;
    }
    if shown.previous.as_ref() == Some(ec) {
        return !buffer_passed;
    }
    false
}

/// The stale-snapshot guard of one maintainer process (module docs).
#[derive(Default)]
pub struct SnapshotGuard {
    /// Ledger version of the newest snapshot acted on.
    newest: Mutex<Option<u64>>,
    /// Epoch changes whose stored ledger version this process has written or read back.
    recorded: Mutex<HashSet<Addr>>,
    /// A snapshot without a ledger version has been logged.
    warned_unversioned: AtomicBool,
}

impl SnapshotGuard {
    /// Admit a snapshot read at `version`: `Err(newest)` if it is older than the newest one
    /// admitted so far. A snapshot without a version (`None`) is admitted, logged once per
    /// process; it erases nothing ([`erase_unneeded`]) and records nothing
    /// ([`SnapshotGuard::record_all`]).
    pub fn admit(&self, version: Option<u64>) -> Result<(), u64> {
        match version {
            Some(v) => self.accept(v),
            None => {
                if !self.warned_unversioned.swap(true, Ordering::Relaxed) {
                    wlog!("network-node: [pq] a state view response has no usable X-Aptos-Ledger-Version header: nothing is erased on such snapshots");
                }
                Ok(())
            }
        }
    }

    fn accept(&self, version: u64) -> Result<(), u64> {
        let mut newest = self.newest.lock().unwrap();
        match *newest {
            Some(n) if version < n => Err(n),
            _ => {
                *newest = Some(version);
                Ok(())
            }
        }
    }

    /// Before the node may store material for `ec`: store `version` (the ledger version of the
    /// snapshot that shows `ec`) as `ec`'s ledger version, unless one is stored already.
    pub async fn record(&self, store: &PqState, ec: &Addr, version: u64) -> Result<()> {
        if self.recorded.lock().unwrap().contains(ec) {
            return Ok(());
        }
        if store.get_ledger_version(ec).await?.is_none() {
            store.put_ledger_version(ec, version).await?;
        }
        self.recorded.lock().unwrap().insert(*ec);
        Ok(())
    }

    /// [`SnapshotGuard::record`] for each of the `handed` epoch changes; nothing for a snapshot
    /// without a version.
    pub async fn record_all(&self, store: &PqState, handed: &[Addr], version: Option<u64>) -> Result<()> {
        let Some(version) = version else { return Ok(()) };
        for ec in handed {
            self.record(store, ec, version)
                .await
                .map_err(|e| e.context(format!("store ledger version of epoch change {}", addr_hex(ec))))?;
        }
        Ok(())
    }

    /// Erased epoch changes: their ledger versions are gone with them.
    pub fn forget(&self, ecs: &[Addr]) {
        let mut r = self.recorded.lock().unwrap();
        for ec in ecs {
            r.remove(ec);
        }
    }
}

/// Whether a snapshot at `ledger_version` may decide to erase `ec`: it is not older than the
/// ledger version stored for `ec`. Material stored without one is decided by any snapshot. A
/// read error keeps the material.
async fn snapshot_covers(store: &PqState, ec: &Addr, ledger_version: u64) -> bool {
    match store.get_ledger_version(ec).await {
        Ok(Some(v)) if ledger_version < v => {
            wlog!(
                "network-node: [pq] epoch change {} not shown by the snapshot at ledger version {}, older than {} where this node learned of it: kept",
                addr_hex(ec),
                ledger_version,
                v
            );
            false
        }
        Ok(_) => true,
        Err(e) => {
            wlog!("network-node: [pq] read ledger version of epoch change {}: {:#}", addr_hex(ec), e);
            false
        }
    }
}

/// Make the store's epoch index (`v1/epoch/<N>`, read by the request path) list the epochs this
/// node serves: the current epoch, and the previous one until the buffer window has passed. The
/// current epoch's entry is written from `secrets` (`(keypair id, producing session)` of every
/// current secret): an epoch's entry is written once, while it is current, and kept after. New
/// entries are written first; entries of other epochs are deleted only on a snapshot with a
/// ledger version, like the material itself ([`erase_unneeded`]).
pub async fn sync_epoch_index(
    store: &PqState,
    epoch: u64,
    shown: &ShownEpochChanges,
    buffer_passed: bool,
    may_delete: bool,
    secrets: &[(Addr, Addr)],
) -> Result<()> {
    let mut served: Vec<u64> = Vec::new();
    if let Some(ec) = shown.current {
        let entry = EpochIndex { epoch_change: ec, secrets: secrets.to_vec() };
        if store.get_epoch_index(epoch).await?.as_ref() != Some(&entry) {
            store.put_epoch_index(epoch, &entry).await?;
        }
        served.push(epoch);
    }
    if !buffer_passed && shown.previous.is_some() {
        served.push(epoch.saturating_sub(1));
    }
    if may_delete {
        for n in store.indexed_epochs().await? {
            if !served.contains(&n) {
                store.delete_epoch_index(n).await?;
            }
        }
    }
    Ok(())
}

/// Erase what `ec` owns: the session directories tagged with it, then (only if that succeeded) its
/// seed and ledger version. Returns the number of directories and of entries erased.
async fn erase_epoch_change(store: &PqState, ec: &Addr) -> Result<(usize, usize)> {
    let dirs = shares::erase_tagged(store, &epoch_change_hex(ec)).await?;
    Ok((dirs, shares::erase_attempt(store, ec).await?))
}

/// Erase the material of every epoch change `node` holds that is not [`needed`] according to
/// `shown`, read at `ledger_version`, provided that snapshot is not older than the one from which
/// the node learned of the epoch change. Nothing on a snapshot without a ledger version. Returns
/// the epoch changes erased.
pub async fn erase_unneeded(
    store: &PqState,
    shown: &ShownEpochChanges,
    ledger_version: Option<u64>,
    buffer_passed: bool,
) -> Vec<Addr> {
    let Some(ledger_version) = ledger_version else { return Vec::new() };
    let mut erased = Vec::new();
    let held = match shares::held_epoch_changes(store).await {
        Ok(h) => h,
        Err(e) => {
            wlog!("network-node: [pq] list the epoch changes this node holds: {:#}", e);
            return erased;
        }
    };
    for ec in held {
        if needed(&ec, shown, buffer_passed) || !snapshot_covers(store, &ec, ledger_version).await {
            continue;
        }
        // The tagged material first, the seed last: a crash in between leaves the seed, which
        // marks the epoch change as still to be erased.
        match erase_epoch_change(store, &ec).await {
            Ok((dirs, entries)) => {
                wlog!(
                    "network-node: [pq] epoch change {} no longer needed: erased its material ({dirs} session directories, {entries} entries)",
                    addr_hex(&ec)
                );
                erased.push(ec);
            }
            Err(e) => wlog!("network-node: [pq] erase epoch change {}: {:#}", addr_hex(&ec), e),
        }
    }
    erased
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ec(b: u8) -> Addr {
        [b; 32]
    }

    fn shown(current: Option<u8>, previous: Option<u8>, running: Option<u8>, running_failed: bool) -> ShownEpochChanges {
        ShownEpochChanges { current: current.map(ec), previous: previous.map(ec), running: running.map(ec), running_failed }
    }

    #[test]
    fn current_and_running_are_needed() {
        let s = shown(Some(3), Some(1), Some(5), false);
        for buffer_passed in [false, true] {
            assert!(needed(&ec(3), &s, buffer_passed), "current");
            assert!(needed(&ec(5), &s, buffer_passed), "running");
        }
    }

    #[test]
    fn failed_running_attempt_is_not_needed() {
        let s = shown(Some(3), Some(1), Some(5), true);
        assert!(!needed(&ec(5), &s, false));
        assert!(needed(&ec(3), &s, true), "current stays");
    }

    #[test]
    fn previous_is_needed_for_the_buffer_window() {
        let s = shown(Some(3), Some(1), None, false);
        assert!(needed(&ec(1), &s, false));
        assert!(!needed(&ec(1), &s, true));
        // An epoch set up without PQ keys (no secret) after a PQ one: no current, the PQ one is
        // previous.
        let s = shown(None, Some(6), None, false);
        assert!(needed(&ec(6), &s, false));
        assert!(!needed(&ec(6), &s, true));
    }

    #[test]
    fn anything_not_shown_is_not_needed() {
        let s = shown(Some(3), Some(1), Some(5), false);
        for other in [2, 4, 6, 9] {
            assert!(!needed(&ec(other), &s, false), "{other}");
        }
    }

    #[tokio::test]
    async fn an_unneeded_epoch_change_loses_its_tagged_directories_then_its_seed() {
        use ace_state_store::{MemoryStore, Role};
        use std::sync::Arc;
        let store = PqState::open(Arc::new(MemoryStore::new())).await.unwrap();
        for b in [1u8, 2] {
            store.put_epoch_seed(&ec(b), &[b; 32]).await.unwrap();
            let tag = epoch_change_hex(&ec(b));
            store.put_item(Role::VssHolders, &[b; 32], Some(&tag), "vss/0", b"s").await.unwrap();
            store.put_item(Role::Shares, &[0x10 + b; 32], Some(&tag), "my-result", b"x").await.unwrap();
        }
        store.put_item(Role::ReconPlayers, &[9u8; 32], None, "result", b"untagged").await.unwrap();
        let shown = shown(Some(2), None, None, false);
        let erased = erase_unneeded(&store, &shown, Some(10), false).await;
        assert_eq!(erased, vec![ec(1)]);
        assert!(store.get_epoch_seed(&ec(1)).await.unwrap().is_none());
        assert!(store.get_item(Role::VssHolders, &[1u8; 32], "vss/0").await.unwrap().is_none());
        assert!(store.get_item(Role::Shares, &[0x11; 32], "my-result").await.unwrap().is_none());
        assert!(store.get_epoch_seed(&ec(2)).await.unwrap().is_some());
        assert!(store.get_item(Role::Shares, &[0x12; 32], "my-result").await.unwrap().is_some());
        assert!(store.get_item(Role::ReconPlayers, &[9u8; 32], "result").await.unwrap().is_some(), "untagged material stays");
        // Nothing is erased on a snapshot without a ledger version.
        assert!(erase_unneeded(&store, &shown, None, false).await.is_empty());
    }

    #[test]
    fn guard_rejects_snapshots_older_than_the_newest_used() {
        let g = SnapshotGuard::default();
        assert_eq!(g.admit(Some(10)), Ok(()));
        assert_eq!(g.admit(Some(12)), Ok(()));
        assert_eq!(g.admit(Some(11)), Err(12));
        assert_eq!(g.admit(Some(12)), Ok(()), "the same version again");
        assert_eq!(g.admit(None), Ok(()), "no version: admitted, cannot be ordered");
        assert_eq!(g.admit(Some(11)), Err(12), "an unversioned snapshot does not move the guard");
        assert_eq!(g.admit(Some(13)), Ok(()));
    }
}
