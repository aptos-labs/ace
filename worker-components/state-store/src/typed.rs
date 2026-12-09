// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Typed layer over a [`StateStore`]: epoch seeds, PQ shares, pending dealing
//! metadata, and epoch-based garbage collection.
//!
//! Key layout (all under `v1/`):
//!
//! | Item | Key |
//! |---|---|
//! | manifest | `v1/manifest` |
//! | epoch seed | `v1/e/<epoch:020>/seed` |
//! | share | `v1/e/<epoch:020>/share/<secret_id>` |
//! | pending dealing | `v1/pending/<key>` |
//! | epoch-scoped scratch | `v1/e/<epoch:020>/x/<name>` |
//!
//! The raw interface has no `list`, so this layer keeps a **manifest** of the
//! keys it has written. Ordering keeps the manifest a superset of what exists:
//! on `put` the manifest is updated *before* the value; on `delete` the value
//! is removed *before* the manifest entry. A crash can leave a dangling
//! manifest entry (harmless: `get` returns `None`, GC deletes it again) but
//! never an unlisted value.
//!
//! **Ordering rule for callers (§8.3).** Write the new epoch's seed and shares
//! first, then call [`PqState::gc`] (or the explicit deletes) for old ones.
//! `gc` never deletes epochs `>= current - 1`, so calling it with the new
//! epoch after the new state is written is always safe.

use crate::{validate_key, EncryptedStore, StateStore};
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// Epochs kept by [`PqState::gc`]: current + previous, matching the
/// network-node buffer window in which previous-epoch shares are still served.
pub const RETAINED_EPOCHS: u64 = 2;

const MANIFEST_KEY: &str = "v1/manifest";
const EPOCH_PREFIX: &str = "v1/e/";
const PENDING_PREFIX: &str = "v1/pending/";
pub const EPOCH_SEED_LEN: usize = 32;

fn seed_key(epoch: u64) -> String {
    format!("{EPOCH_PREFIX}{epoch:020}/seed")
}

fn share_key(secret_id: &str, epoch: u64) -> Result<String> {
    check_segment("secret id", secret_id)?;
    Ok(format!("{EPOCH_PREFIX}{epoch:020}/share/{secret_id}"))
}

fn scratch_key(epoch: u64, name: &str) -> Result<String> {
    let k = format!("{EPOCH_PREFIX}{epoch:020}/x/{name}");
    validate_key(&k).with_context(|| format!("invalid scratch name {name:?}"))?;
    Ok(k)
}

fn pending_key(key: &str) -> Result<String> {
    let k = format!("{PENDING_PREFIX}{key}");
    validate_key(&k).with_context(|| format!("invalid pending-dealing key {key:?}"))?;
    Ok(k)
}

fn check_segment(what: &str, s: &str) -> Result<()> {
    if s.contains('/') {
        bail!("{what} {s:?} must not contain '/'");
    }
    validate_key(s).with_context(|| format!("invalid {what} {s:?}"))
}

#[derive(Debug, PartialEq, Eq)]
enum Parsed<'a> {
    Seed { epoch: u64 },
    Share { epoch: u64, secret_id: &'a str },
    Scratch { epoch: u64, name: &'a str },
    Pending { key: &'a str },
    Unknown,
}

fn parse_key(k: &str) -> Parsed<'_> {
    if let Some(rest) = k.strip_prefix(PENDING_PREFIX) {
        return Parsed::Pending { key: rest };
    }
    let Some(rest) = k.strip_prefix(EPOCH_PREFIX) else { return Parsed::Unknown };
    let Some((epoch_s, tail)) = rest.split_once('/') else { return Parsed::Unknown };
    let Ok(epoch) = epoch_s.parse::<u64>() else { return Parsed::Unknown };
    if tail == "seed" {
        Parsed::Seed { epoch }
    } else if let Some(id) = tail.strip_prefix("share/") {
        Parsed::Share { epoch, secret_id: id }
    } else if let Some(name) = tail.strip_prefix("x/") {
        Parsed::Scratch { epoch, name }
    } else {
        Parsed::Unknown
    }
}

/// Outcome of a [`PqState::gc`] pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    pub seeds_deleted: Vec<u64>,
    pub shares_deleted: Vec<(String, u64)>,
    /// `(epoch, name)` of deleted scratch entries.
    pub scratch_deleted: Vec<(u64, String)>,
}

impl GcReport {
    pub fn is_empty(&self) -> bool {
        self.seeds_deleted.is_empty()
            && self.shares_deleted.is_empty()
            && self.scratch_deleted.is_empty()
    }
}

/// Typed PQ state. Assumes it is the **only writer** of the underlying store.
pub struct PqState {
    store: Arc<dyn StateStore>,
    /// In-memory copy of the persisted manifest. The mutex also serializes
    /// all writes from this process.
    manifest: Mutex<BTreeSet<String>>,
}

impl PqState {
    /// Load from an already-wrapped store. Callers in production should pass an
    /// [`EncryptedStore`]; see [`PqState::open_encrypted`].
    pub async fn open(store: Arc<dyn StateStore>) -> Result<Self> {
        let manifest = match store.get(MANIFEST_KEY).await.context("read state manifest")? {
            Some(bytes) => serde_json::from_slice::<BTreeSet<String>>(&bytes)
                .context("decode state manifest")?,
            None => BTreeSet::new(),
        };
        Ok(PqState { store, manifest: Mutex::new(manifest) })
    }

    /// Wrap `raw` in [`EncryptedStore`] keyed from `account_sk` (32-byte
    /// Ed25519 seed) and load.
    pub async fn open_encrypted(raw: Arc<dyn StateStore>, account_sk: &[u8]) -> Result<Self> {
        let enc: Arc<dyn StateStore> = Arc::new(EncryptedStore::from_account_sk(raw, account_sk)?);
        Self::open(enc).await
    }

    async fn persist_manifest(&self, m: &BTreeSet<String>) -> Result<()> {
        let bytes = serde_json::to_vec(m)?;
        self.store.put(MANIFEST_KEY, &bytes).await.context("write state manifest")
    }

    async fn put_tracked(&self, key: &str, value: &[u8]) -> Result<()> {
        let mut m = self.manifest.lock().await;
        if !m.contains(key) {
            let mut next = m.clone();
            next.insert(key.to_string());
            self.persist_manifest(&next).await?;
            *m = next;
        }
        self.store.put(key, value).await
    }

    async fn delete_tracked(&self, key: &str) -> Result<()> {
        let mut m = self.manifest.lock().await;
        self.delete_locked(&mut m, std::slice::from_ref(&key.to_string())).await
    }

    async fn delete_locked(&self, m: &mut BTreeSet<String>, keys: &[String]) -> Result<()> {
        for k in keys {
            self.store.delete(k).await?;
        }
        let mut next = m.clone();
        let mut changed = false;
        for k in keys {
            changed |= next.remove(k);
        }
        if changed {
            self.persist_manifest(&next).await?;
            *m = next;
        }
        Ok(())
    }

    // ── Epoch seed ──────────────────────────────────────────────────────────

    pub async fn put_epoch_seed(&self, epoch: u64, seed: &[u8; EPOCH_SEED_LEN]) -> Result<()> {
        self.put_tracked(&seed_key(epoch), seed).await
    }

    pub async fn get_epoch_seed(&self, epoch: u64) -> Result<Option<Zeroizing<[u8; EPOCH_SEED_LEN]>>> {
        let Some(v) = self.store.get(&seed_key(epoch)).await? else { return Ok(None) };
        let v = Zeroizing::new(v);
        if v.len() != EPOCH_SEED_LEN {
            bail!("epoch {epoch} seed has length {}, expected {EPOCH_SEED_LEN}", v.len());
        }
        let mut out = Zeroizing::new([0u8; EPOCH_SEED_LEN]);
        out.copy_from_slice(&v);
        Ok(Some(out))
    }

    pub async fn delete_epoch_seed(&self, epoch: u64) -> Result<()> {
        self.delete_tracked(&seed_key(epoch)).await
    }

    // ── Shares ──────────────────────────────────────────────────────────────

    pub async fn put_share(&self, secret_id: &str, epoch: u64, share: &[u8]) -> Result<()> {
        self.put_tracked(&share_key(secret_id, epoch)?, share).await
    }

    pub async fn get_share(&self, secret_id: &str, epoch: u64) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.store.get(&share_key(secret_id, epoch)?).await?.map(Zeroizing::new))
    }

    pub async fn delete_share(&self, secret_id: &str, epoch: u64) -> Result<()> {
        self.delete_tracked(&share_key(secret_id, epoch)?).await
    }

    // ── Pending dealing metadata (opaque) ───────────────────────────────────

    pub async fn put_pending(&self, key: &str, blob: &[u8]) -> Result<()> {
        self.put_tracked(&pending_key(key)?, blob).await
    }

    pub async fn get_pending(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.store.get(&pending_key(key)?).await
    }

    pub async fn delete_pending(&self, key: &str) -> Result<()> {
        self.delete_tracked(&pending_key(key)?).await
    }

    // ── Epoch-scoped scratch (opaque, GC'd with its epoch) ─────────────────

    /// Protocol state that belongs to one epoch (e.g. a verified VSS opening
    /// before it is summed into a share, or a received DKR masked opening).
    /// `name` may contain `/`. Deleted by [`PqState::gc`] together with the
    /// epoch's seed and shares, or earlier by the owner.
    pub async fn put_scratch(&self, epoch: u64, name: &str, blob: &[u8]) -> Result<()> {
        self.put_tracked(&scratch_key(epoch, name)?, blob).await
    }

    pub async fn get_scratch(&self, epoch: u64, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.store.get(&scratch_key(epoch, name)?).await?.map(Zeroizing::new))
    }

    pub async fn delete_scratch(&self, epoch: u64, name: &str) -> Result<()> {
        self.delete_tracked(&scratch_key(epoch, name)?).await
    }

    /// Delete several scratch entries with one manifest update.
    pub async fn delete_scratch_many(&self, epoch: u64, names: &[String]) -> Result<()> {
        let keys = names
            .iter()
            .map(|n| scratch_key(epoch, n))
            .collect::<Result<Vec<_>>>()?;
        let mut m = self.manifest.lock().await;
        self.delete_locked(&mut m, &keys).await
    }

    /// Scratch names under `epoch` starting with `prefix`, ascending.
    pub async fn scratch_names(&self, epoch: u64, prefix: &str) -> Vec<String> {
        let m = self.manifest.lock().await;
        m.iter()
            .filter_map(|k| match parse_key(k) {
                Parsed::Scratch { epoch: e, name } if e == epoch && name.starts_with(prefix) => {
                    Some(name.to_string())
                }
                _ => None,
            })
            .collect()
    }

    /// `(epoch, name)` of every scratch entry, under any epoch, whose name starts with
    /// `prefix`, ascending. For items scoped to something other than the key they are stored
    /// under (e.g. one transition attempt's material kept under an older label).
    pub async fn scratch_entries(&self, prefix: &str) -> Vec<(u64, String)> {
        let m = self.manifest.lock().await;
        m.iter()
            .filter_map(|k| match parse_key(k) {
                Parsed::Scratch { epoch, name } if name.starts_with(prefix) => Some((epoch, name.to_string())),
                _ => None,
            })
            .collect()
    }

    /// Delete the given `(epoch, name)` scratch entries with one manifest update.
    pub async fn delete_scratch_entries(&self, entries: &[(u64, String)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let keys = entries
            .iter()
            .map(|(e, n)| scratch_key(*e, n))
            .collect::<Result<Vec<_>>>()?;
        let mut m = self.manifest.lock().await;
        self.delete_locked(&mut m, &keys).await
    }

    // ── Listing (from the manifest) ─────────────────────────────────────────

    /// Epochs that have a seed or at least one share recorded, ascending.
    pub async fn epochs(&self) -> Vec<u64> {
        let m = self.manifest.lock().await;
        let set: BTreeSet<u64> = m
            .iter()
            .filter_map(|k| match parse_key(k) {
                Parsed::Seed { epoch }
                | Parsed::Share { epoch, .. }
                | Parsed::Scratch { epoch, .. } => Some(epoch),
                _ => None,
            })
            .collect();
        set.into_iter().collect()
    }

    /// Secret ids with a share recorded for `epoch`, ascending.
    pub async fn share_ids(&self, epoch: u64) -> Vec<String> {
        let m = self.manifest.lock().await;
        m.iter()
            .filter_map(|k| match parse_key(k) {
                Parsed::Share { epoch: e, secret_id } if e == epoch => Some(secret_id.to_string()),
                _ => None,
            })
            .collect()
    }

    /// Pending-dealing keys, ascending.
    pub async fn pending_keys(&self) -> Vec<String> {
        let m = self.manifest.lock().await;
        m.iter()
            .filter_map(|k| match parse_key(k) {
                Parsed::Pending { key } => Some(key.to_string()),
                _ => None,
            })
            .collect()
    }

    // ── Garbage collection ──────────────────────────────────────────────────

    /// Delete seeds and shares older than the buffer window: everything with
    /// `epoch < current_epoch - (RETAINED_EPOCHS - 1)`, i.e. keep current and
    /// previous. Epochs newer than `current_epoch` are kept. Pending-dealing
    /// blobs are not epoch-scoped and are left to their owner.
    pub async fn gc(&self, current_epoch: u64) -> Result<GcReport> {
        let min_keep = current_epoch.saturating_sub(RETAINED_EPOCHS - 1);
        self.gc_where(|epoch| epoch >= min_keep).await
    }

    /// Delete every seed, share and scratch entry whose epoch (key label) fails `keep`. For
    /// callers whose epoch keys are not consecutive numbers (PQ key labels, one per transition
    /// attempt). Pending-dealing blobs are left alone.
    pub async fn gc_where(&self, keep: impl Fn(u64) -> bool) -> Result<GcReport> {
        let mut m = self.manifest.lock().await;
        let mut report = GcReport::default();
        let mut doomed = Vec::new();
        for k in m.iter() {
            match parse_key(k) {
                Parsed::Seed { epoch } if !keep(epoch) => {
                    report.seeds_deleted.push(epoch);
                    doomed.push(k.clone());
                }
                Parsed::Share { epoch, secret_id } if !keep(epoch) => {
                    report.shares_deleted.push((secret_id.to_string(), epoch));
                    doomed.push(k.clone());
                }
                Parsed::Scratch { epoch, name } if !keep(epoch) => {
                    report.scratch_deleted.push((epoch, name.to_string()));
                    doomed.push(k.clone());
                }
                _ => {}
            }
        }
        if !doomed.is_empty() {
            self.delete_locked(&mut m, &doomed).await?;
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryStore;

    const SK: [u8; 32] = [3u8; 32];

    async fn fresh() -> (Arc<MemoryStore>, PqState) {
        let mem = Arc::new(MemoryStore::new());
        let st = PqState::open_encrypted(mem.clone(), &SK).await.unwrap();
        (mem, st)
    }

    #[test]
    fn key_layout_round_trips() {
        assert_eq!(seed_key(7), "v1/e/00000000000000000007/seed");
        assert_eq!(parse_key(&seed_key(7)), Parsed::Seed { epoch: 7 });
        let k = share_key("0xabc", u64::MAX).unwrap();
        assert_eq!(parse_key(&k), Parsed::Share { epoch: u64::MAX, secret_id: "0xabc" });
        assert_eq!(parse_key("v1/pending/x/y"), Parsed::Pending { key: "x/y" });
        let k = scratch_key(3, "vss/0xab/2").unwrap();
        assert_eq!(k, "v1/e/00000000000000000003/x/vss/0xab/2");
        assert_eq!(parse_key(&k), Parsed::Scratch { epoch: 3, name: "vss/0xab/2" });
        assert!(scratch_key(3, "").is_err());
        assert!(scratch_key(3, "a//b").is_err());
        assert_eq!(parse_key(MANIFEST_KEY), Parsed::Unknown);
        assert!(share_key("a/b", 1).is_err());
        assert!(share_key("..", 1).is_err());
        assert!(pending_key("").is_err());
    }

    #[tokio::test]
    async fn seed_share_pending_round_trip() {
        let (_, st) = fresh().await;
        assert!(st.get_epoch_seed(5).await.unwrap().is_none());
        st.put_epoch_seed(5, &[9u8; 32]).await.unwrap();
        assert_eq!(*st.get_epoch_seed(5).await.unwrap().unwrap(), [9u8; 32]);

        let share = vec![0xAB; 487 * 1024];
        st.put_share("0xs1", 5, &share).await.unwrap();
        assert_eq!(&**st.get_share("0xs1", 5).await.unwrap().unwrap(), &share[..]);
        assert!(st.get_share("0xs1", 6).await.unwrap().is_none());
        assert!(st.get_share("0xs2", 5).await.unwrap().is_none());

        st.put_pending("dkr/0xsession", b"meta").await.unwrap();
        assert_eq!(st.get_pending("dkr/0xsession").await.unwrap().as_deref(), Some(&b"meta"[..]));

        assert_eq!(st.epochs().await, vec![5]);
        assert_eq!(st.share_ids(5).await, vec!["0xs1".to_string()]);
        assert_eq!(st.pending_keys().await, vec!["dkr/0xsession".to_string()]);

        st.delete_share("0xs1", 5).await.unwrap();
        st.delete_epoch_seed(5).await.unwrap();
        st.delete_pending("dkr/0xsession").await.unwrap();
        assert!(st.get_share("0xs1", 5).await.unwrap().is_none());
        assert!(st.get_epoch_seed(5).await.unwrap().is_none());
        assert!(st.get_pending("dkr/0xsession").await.unwrap().is_none());
        assert!(st.epochs().await.is_empty());
        assert!(st.pending_keys().await.is_empty());
        // Idempotent deletes.
        st.delete_share("0xs1", 5).await.unwrap();
    }

    #[tokio::test]
    async fn manifest_survives_reopen() {
        let (mem, st) = fresh().await;
        st.put_epoch_seed(1, &[1u8; 32]).await.unwrap();
        st.put_share("0xa", 1, b"s").await.unwrap();
        drop(st);
        let st = PqState::open_encrypted(mem.clone(), &SK).await.unwrap();
        assert_eq!(st.epochs().await, vec![1]);
        assert_eq!(st.share_ids(1).await, vec!["0xa".to_string()]);
        // Wrong account key cannot read the manifest: fail loudly at open.
        assert!(PqState::open_encrypted(mem, &[4u8; 32]).await.is_err());
    }

    #[tokio::test]
    async fn gc_keeps_current_and_previous() {
        let (mem, st) = fresh().await;
        for e in 1..=5u64 {
            st.put_epoch_seed(e, &[e as u8; 32]).await.unwrap();
            st.put_share("0xa", e, b"a").await.unwrap();
            st.put_share("0xb", e, b"b").await.unwrap();
        }
        st.put_epoch_seed(6, &[6u8; 32]).await.unwrap(); // next epoch, written early
        st.put_pending("p", b"x").await.unwrap();

        let r = st.gc(4).await.unwrap();
        assert_eq!(r.seeds_deleted, vec![1, 2]);
        assert_eq!(
            r.shares_deleted,
            vec![("0xa".into(), 1), ("0xb".into(), 1), ("0xa".into(), 2), ("0xb".into(), 2)]
        );
        assert_eq!(st.epochs().await, vec![3, 4, 5, 6]);
        assert!(st.get_epoch_seed(2).await.unwrap().is_none());
        assert!(st.get_share("0xa", 2).await.unwrap().is_none());
        assert!(st.get_epoch_seed(3).await.unwrap().is_some());
        assert!(st.get_share("0xb", 3).await.unwrap().is_some());
        assert!(st.get_pending("p").await.unwrap().is_some());
        // Values are physically gone from the backend, not just the manifest.
        assert!(!mem.keys().iter().any(|k| k.contains("/00000000000000000002/")));

        // Idempotent; epoch 0/1 edge cases don't underflow.
        assert!(st.gc(4).await.unwrap().is_empty());
        assert!(st.gc(0).await.unwrap().is_empty());
        assert!(st.gc(1).await.unwrap().is_empty());

        // GC survives reopen (manifest persisted).
        drop(st);
        let st = PqState::open_encrypted(mem, &SK).await.unwrap();
        assert_eq!(st.epochs().await, vec![3, 4, 5, 6]);
    }

    #[tokio::test]
    async fn gc_where_keeps_non_consecutive_labels() {
        let (_, st) = fresh().await;
        for l in [0u64, 3, 7, 9] {
            st.put_epoch_seed(l, &[l as u8; 32]).await.unwrap();
            st.put_scratch(l, "x/1", b"x").await.unwrap();
        }
        st.put_share("0xa", 7, b"a").await.unwrap();
        st.put_pending("p", b"x").await.unwrap();
        let r = st.gc_where(|l| l == 7 || l > 8).await.unwrap();
        assert_eq!(r.seeds_deleted, vec![0, 3]);
        assert_eq!(r.scratch_deleted, vec![(0, "x/1".to_string()), (3, "x/1".to_string())]);
        assert!(r.shares_deleted.is_empty());
        assert_eq!(st.epochs().await, vec![7, 9]);
        assert!(st.get_pending("p").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn scratch_round_trip_and_gc() {
        let (_, st) = fresh().await;
        st.put_scratch(5, "vss/0xa/1", b"one").await.unwrap();
        st.put_scratch(5, "vss/0xa/2", b"two").await.unwrap();
        st.put_scratch(5, "dkr/0xb/y", b"y").await.unwrap();
        st.put_scratch(6, "vss/0xc/0", b"six").await.unwrap();
        assert_eq!(&**st.get_scratch(5, "vss/0xa/2").await.unwrap().unwrap(), b"two");
        assert_eq!(
            st.scratch_names(5, "vss/").await,
            vec!["vss/0xa/1".to_string(), "vss/0xa/2".to_string()]
        );
        assert_eq!(st.scratch_names(5, "").await.len(), 3);
        assert_eq!(st.epochs().await, vec![5, 6]);
        st.delete_scratch_many(5, &["vss/0xa/1".into(), "vss/0xa/2".into()]).await.unwrap();
        assert!(st.get_scratch(5, "vss/0xa/1").await.unwrap().is_none());
        assert_eq!(st.scratch_names(5, "").await, vec!["dkr/0xb/y".to_string()]);
        let r = st.gc(7).await.unwrap();
        assert_eq!(r.scratch_deleted, vec![(5, "dkr/0xb/y".to_string())]);
        assert!(st.get_scratch(6, "vss/0xc/0").await.unwrap().is_some());
        st.delete_scratch(6, "vss/0xc/0").await.unwrap();
        assert!(st.epochs().await.is_empty());
    }

    #[tokio::test]
    async fn scratch_entries_across_epochs() {
        let (_mem, st) = fresh().await;
        st.put_scratch(3, "att/00000000000000000007/vss/ab/0", b"a").await.unwrap();
        st.put_scratch(7, "att/00000000000000000007/ec", b"b").await.unwrap();
        st.put_scratch(7, "vss/cd/1", b"c").await.unwrap();
        st.put_scratch(3, "att/00000000000000000008/dkr-seed", b"d").await.unwrap();
        let e = st.scratch_entries("att/00000000000000000007/").await;
        assert_eq!(
            e,
            vec![
                (3, "att/00000000000000000007/vss/ab/0".to_string()),
                (7, "att/00000000000000000007/ec".to_string())
            ]
        );
        st.delete_scratch_entries(&e).await.unwrap();
        assert!(st.scratch_entries("att/00000000000000000007/").await.is_empty());
        assert!(st.get_scratch(3, "att/00000000000000000007/vss/ab/0").await.unwrap().is_none());
        assert!(st.get_scratch(7, "vss/cd/1").await.unwrap().is_some());
        assert_eq!(st.scratch_entries("att/").await.len(), 1);
    }

    #[tokio::test]
    async fn dangling_manifest_entry_is_harmless() {
        // Simulate a crash after the manifest write but before the value write.
        let (mem, st) = fresh().await;
        st.put_epoch_seed(1, &[1u8; 32]).await.unwrap();
        mem.delete(&seed_key(1)).await.unwrap();
        assert!(st.get_epoch_seed(1).await.unwrap().is_none());
        assert_eq!(st.epochs().await, vec![1]);
        assert_eq!(st.gc(3).await.unwrap().seeds_deleted, vec![1]);
        assert!(st.epochs().await.is_empty());
    }
}
