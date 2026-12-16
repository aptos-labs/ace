// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Typed layer over a [`StateStore`]: per-epoch-change seeds, PQ shares,
//! scratch, ledger versions, pending dealing metadata, and garbage collection.
//!
//! Everything except pending dealings is scoped to an **epoch change**: the
//! 32-byte address of an `epoch_change` session on chain (written below as
//! 64 lowercase hex digits, `<ec>`). The all-zero id stands for material not
//! tied to any epoch change.
//!
//! Key layout (all under `v1/`):
//!
//! | Item | Key |
//! |---|---|
//! | manifest | `v1/manifest` |
//! | seed | `v1/ec/<ec>/seed` |
//! | share | `v1/ec/<ec>/share/<secret_id>` |
//! | scratch | `v1/ec/<ec>/x/<name>` |
//! | ledger version | `v1/ec/<ec>/ledger-version` |
//! | pending dealing | `v1/pending/<key>` |
//!
//! The raw interface has no `list`, so this layer keeps a **manifest** of the
//! keys it has written. Ordering keeps the manifest a superset of what exists:
//! on `put` the manifest is updated *before* the value; on `delete` the value
//! is removed *before* the manifest entry. A crash can leave a dangling
//! manifest entry (harmless: `get` returns `None`, GC deletes it again) but
//! never an unlisted value.
//!
//! **Ordering rule for callers.** Write the new epoch change's seed and shares
//! first, then delete old ones ([`PqState::gc_where`] or the explicit deletes).

use crate::{validate_key, EncryptedStore, StateStore};
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

const MANIFEST_KEY: &str = "v1/manifest";
const EPOCH_CHANGE_PREFIX: &str = "v1/ec/";
const PENDING_PREFIX: &str = "v1/pending/";
pub const EPOCH_SEED_LEN: usize = 32;
const LEDGER_VERSION_LEAF: &str = "ledger-version";

/// Epoch-change id: the address of an `epoch_change` session.
type Ec = [u8; 32];

/// `ec` as 64 lowercase hex digits, the form used in keys and scratch names.
pub fn epoch_change_hex(ec: &Ec) -> String {
    ec.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_epoch_change_hex(s: &str) -> Option<Ec> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn seed_key(ec: &Ec) -> String {
    format!("{EPOCH_CHANGE_PREFIX}{}/seed", epoch_change_hex(ec))
}

fn ledger_version_key(ec: &Ec) -> String {
    format!("{EPOCH_CHANGE_PREFIX}{}/{LEDGER_VERSION_LEAF}", epoch_change_hex(ec))
}

fn share_key(secret_id: &str, ec: &Ec) -> Result<String> {
    check_segment("secret id", secret_id)?;
    let k = format!("{EPOCH_CHANGE_PREFIX}{}/share/{secret_id}", epoch_change_hex(ec));
    validate_key(&k).with_context(|| format!("invalid secret id {secret_id:?}"))?;
    Ok(k)
}

fn scratch_key(ec: &Ec, name: &str) -> Result<String> {
    let k = format!("{EPOCH_CHANGE_PREFIX}{}/x/{name}", epoch_change_hex(ec));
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
    Seed { ec: Ec },
    Share { ec: Ec, secret_id: &'a str },
    Scratch { ec: Ec, name: &'a str },
    LedgerVersion { ec: Ec },
    Pending { key: &'a str },
    Unknown,
}

impl Parsed<'_> {
    fn epoch_change(&self) -> Option<Ec> {
        match self {
            Parsed::Seed { ec }
            | Parsed::Share { ec, .. }
            | Parsed::Scratch { ec, .. }
            | Parsed::LedgerVersion { ec } => Some(*ec),
            Parsed::Pending { .. } | Parsed::Unknown => None,
        }
    }
}

fn parse_key(k: &str) -> Parsed<'_> {
    if let Some(rest) = k.strip_prefix(PENDING_PREFIX) {
        return Parsed::Pending { key: rest };
    }
    let Some(rest) = k.strip_prefix(EPOCH_CHANGE_PREFIX) else { return Parsed::Unknown };
    let Some((ec_s, tail)) = rest.split_once('/') else { return Parsed::Unknown };
    let Some(ec) = parse_epoch_change_hex(ec_s) else { return Parsed::Unknown };
    if tail == "seed" {
        Parsed::Seed { ec }
    } else if tail == LEDGER_VERSION_LEAF {
        Parsed::LedgerVersion { ec }
    } else if let Some(id) = tail.strip_prefix("share/") {
        Parsed::Share { ec, secret_id: id }
    } else if let Some(name) = tail.strip_prefix("x/") {
        Parsed::Scratch { ec, name }
    } else {
        Parsed::Unknown
    }
}

/// Outcome of a [`PqState::gc_where`] pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    pub seeds_deleted: Vec<[u8; 32]>,
    /// `(secret_id, epoch change)` of deleted shares.
    pub shares_deleted: Vec<(String, [u8; 32])>,
    /// `(epoch change, name)` of deleted scratch entries.
    pub scratch_deleted: Vec<([u8; 32], String)>,
    /// Epoch changes whose ledger version was deleted.
    pub ledger_versions_deleted: Vec<[u8; 32]>,
}

impl GcReport {
    pub fn is_empty(&self) -> bool {
        self.seeds_deleted.is_empty()
            && self.shares_deleted.is_empty()
            && self.scratch_deleted.is_empty()
            && self.ledger_versions_deleted.is_empty()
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

    /// Seed of the share key registered for epoch change `ec`.
    pub async fn put_epoch_seed(&self, ec: &[u8; 32], seed: &[u8; EPOCH_SEED_LEN]) -> Result<()> {
        self.put_tracked(&seed_key(ec), seed).await
    }

    pub async fn get_epoch_seed(&self, ec: &[u8; 32]) -> Result<Option<Zeroizing<[u8; EPOCH_SEED_LEN]>>> {
        let Some(v) = self.store.get(&seed_key(ec)).await? else { return Ok(None) };
        let v = Zeroizing::new(v);
        if v.len() != EPOCH_SEED_LEN {
            bail!("epoch change {} seed has length {}, expected {EPOCH_SEED_LEN}", epoch_change_hex(ec), v.len());
        }
        let mut out = Zeroizing::new([0u8; EPOCH_SEED_LEN]);
        out.copy_from_slice(&v);
        Ok(Some(out))
    }

    pub async fn delete_epoch_seed(&self, ec: &[u8; 32]) -> Result<()> {
        self.delete_tracked(&seed_key(ec)).await
    }

    pub async fn put_share(&self, secret_id: &str, ec: &[u8; 32], share: &[u8]) -> Result<()> {
        self.put_tracked(&share_key(secret_id, ec)?, share).await
    }

    pub async fn get_share(&self, secret_id: &str, ec: &[u8; 32]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.store.get(&share_key(secret_id, ec)?).await?.map(Zeroizing::new))
    }

    pub async fn delete_share(&self, secret_id: &str, ec: &[u8; 32]) -> Result<()> {
        self.delete_tracked(&share_key(secret_id, ec)?).await
    }

    /// Ledger version of the network snapshot from which this node learned of epoch change
    /// `ec`, written before the node stores any material for `ec`. Deleted with `ec`'s other
    /// entries. An epoch change may be erased only on a snapshot at least this new.
    pub async fn put_ledger_version(&self, ec: &[u8; 32], version: u64) -> Result<()> {
        self.put_tracked(&ledger_version_key(ec), &version.to_le_bytes()).await
    }

    pub async fn get_ledger_version(&self, ec: &[u8; 32]) -> Result<Option<u64>> {
        let Some(v) = self.store.get(&ledger_version_key(ec)).await? else { return Ok(None) };
        let Ok(b) = <[u8; 8]>::try_from(v.as_slice()) else {
            bail!("epoch change {} ledger version has length {}, expected 8", epoch_change_hex(ec), v.len());
        };
        Ok(Some(u64::from_le_bytes(b)))
    }

    /// Opaque pending-dealing metadata, not scoped to an epoch change.
    pub async fn put_pending(&self, key: &str, blob: &[u8]) -> Result<()> {
        self.put_tracked(&pending_key(key)?, blob).await
    }

    pub async fn get_pending(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.store.get(&pending_key(key)?).await
    }

    pub async fn delete_pending(&self, key: &str) -> Result<()> {
        self.delete_tracked(&pending_key(key)?).await
    }

    /// Protocol state that belongs to one epoch change (e.g. a verified VSS
    /// opening before it is summed into a share, or a received DKR masked
    /// opening). `name` may contain `/`. Deleted together with the epoch
    /// change's seed and shares, or earlier by the owner.
    pub async fn put_scratch(&self, ec: &[u8; 32], name: &str, blob: &[u8]) -> Result<()> {
        self.put_tracked(&scratch_key(ec, name)?, blob).await
    }

    pub async fn get_scratch(&self, ec: &[u8; 32], name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.store.get(&scratch_key(ec, name)?).await?.map(Zeroizing::new))
    }

    pub async fn delete_scratch(&self, ec: &[u8; 32], name: &str) -> Result<()> {
        self.delete_tracked(&scratch_key(ec, name)?).await
    }

    /// Delete several scratch entries with one manifest update.
    pub async fn delete_scratch_many(&self, ec: &[u8; 32], names: &[String]) -> Result<()> {
        let keys = names
            .iter()
            .map(|n| scratch_key(ec, n))
            .collect::<Result<Vec<_>>>()?;
        let mut m = self.manifest.lock().await;
        self.delete_locked(&mut m, &keys).await
    }

    /// Scratch names under `ec` starting with `prefix`, ascending.
    pub async fn scratch_names(&self, ec: &[u8; 32], prefix: &str) -> Vec<String> {
        let m = self.manifest.lock().await;
        m.iter()
            .filter_map(|k| match parse_key(k) {
                Parsed::Scratch { ec: e, name } if e == *ec && name.starts_with(prefix) => {
                    Some(name.to_string())
                }
                _ => None,
            })
            .collect()
    }

    /// `(epoch change, name)` of every scratch entry, under any epoch change,
    /// whose name starts with `prefix`, ascending. For items scoped to
    /// something other than the id they are stored under (e.g. one epoch-change
    /// attempt's material kept under the epoch change it reshares from).
    pub async fn scratch_entries(&self, prefix: &str) -> Vec<([u8; 32], String)> {
        let m = self.manifest.lock().await;
        m.iter()
            .filter_map(|k| match parse_key(k) {
                Parsed::Scratch { ec, name } if name.starts_with(prefix) => Some((ec, name.to_string())),
                _ => None,
            })
            .collect()
    }

    /// Delete the given `(epoch change, name)` scratch entries with one manifest update.
    pub async fn delete_scratch_entries(&self, entries: &[([u8; 32], String)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let keys = entries
            .iter()
            .map(|(e, n)| scratch_key(e, n))
            .collect::<Result<Vec<_>>>()?;
        let mut m = self.manifest.lock().await;
        self.delete_locked(&mut m, &keys).await
    }

    /// Epoch changes that have a seed, a share, a scratch entry or a ledger version recorded,
    /// ascending by id.
    pub async fn epoch_changes(&self) -> Vec<[u8; 32]> {
        let m = self.manifest.lock().await;
        let set: BTreeSet<Ec> = m.iter().filter_map(|k| parse_key(k).epoch_change()).collect();
        set.into_iter().collect()
    }

    /// Secret ids with a share recorded for `ec`, ascending.
    pub async fn share_ids(&self, ec: &[u8; 32]) -> Vec<String> {
        let m = self.manifest.lock().await;
        m.iter()
            .filter_map(|k| match parse_key(k) {
                Parsed::Share { ec: e, secret_id } if e == *ec => Some(secret_id.to_string()),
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

    /// Delete every seed, share, scratch entry and ledger version whose epoch
    /// change fails `keep`. Pending-dealing blobs are left alone.
    pub async fn gc_where(&self, keep: impl Fn(&[u8; 32]) -> bool) -> Result<GcReport> {
        let mut m = self.manifest.lock().await;
        let mut report = GcReport::default();
        let mut doomed = Vec::new();
        for k in m.iter() {
            match parse_key(k) {
                Parsed::Seed { ec } if !keep(&ec) => report.seeds_deleted.push(ec),
                Parsed::Share { ec, secret_id } if !keep(&ec) => {
                    report.shares_deleted.push((secret_id.to_string(), ec))
                }
                Parsed::Scratch { ec, name } if !keep(&ec) => {
                    report.scratch_deleted.push((ec, name.to_string()))
                }
                Parsed::LedgerVersion { ec } if !keep(&ec) => report.ledger_versions_deleted.push(ec),
                _ => continue,
            }
            doomed.push(k.clone());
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
    use crate::{MemoryStore, MAX_KEY_LEN};

    const SK: [u8; 32] = [3u8; 32];

    fn ec(b: u8) -> Ec {
        [b; 32]
    }

    async fn fresh() -> (Arc<MemoryStore>, PqState) {
        let mem = Arc::new(MemoryStore::new());
        let st = PqState::open_encrypted(mem.clone(), &SK).await.unwrap();
        (mem, st)
    }

    #[test]
    fn key_layout_round_trips() {
        let h7 = "07".repeat(32);
        assert_eq!(seed_key(&ec(7)), format!("v1/ec/{h7}/seed"));
        assert_eq!(parse_key(&seed_key(&ec(7))), Parsed::Seed { ec: ec(7) });
        let k = share_key("0xabc", &ec(0xff)).unwrap();
        assert_eq!(parse_key(&k), Parsed::Share { ec: ec(0xff), secret_id: "0xabc" });
        assert_eq!(parse_key("v1/pending/x/y"), Parsed::Pending { key: "x/y" });
        let k = scratch_key(&ec(3), "vss/0xab/2").unwrap();
        assert_eq!(k, format!("v1/ec/{}/x/vss/0xab/2", "03".repeat(32)));
        assert_eq!(parse_key(&k), Parsed::Scratch { ec: ec(3), name: "vss/0xab/2" });
        assert!(scratch_key(&ec(3), "").is_err());
        assert!(scratch_key(&ec(3), "a//b").is_err());
        assert_eq!(ledger_version_key(&ec(7)), format!("v1/ec/{h7}/ledger-version"));
        assert_eq!(parse_key(&ledger_version_key(&ec(7))), Parsed::LedgerVersion { ec: ec(7) });
        assert_eq!(parse_key(MANIFEST_KEY), Parsed::Unknown);
        assert_eq!(parse_key(&format!("v1/ec/{}/seed", "AB".repeat(32))), Parsed::Unknown);
        assert_eq!(parse_key("v1/ec/07/seed"), Parsed::Unknown);
        assert!(share_key("a/b", &ec(1)).is_err());
        assert!(share_key("..", &ec(1)).is_err());
        assert!(pending_key("").is_err());
    }

    /// The longest name the network node stores (a DKR attempt's VSS opening
    /// kept under the old epoch change) fits [`MAX_KEY_LEN`].
    #[test]
    fn longest_scratch_name_fits() {
        let name = format!("att/{}/vss/{}/65535", "a".repeat(64), "b".repeat(64));
        let k = scratch_key(&ec(0xcd), &name).unwrap();
        assert!(k.len() <= MAX_KEY_LEN, "{} > {MAX_KEY_LEN}", k.len());
        let share = share_key(&format!("0x{}", "c".repeat(64)), &ec(1)).unwrap();
        assert!(share.len() <= MAX_KEY_LEN);
    }

    #[tokio::test]
    async fn seed_share_pending_round_trip() {
        let (_, st) = fresh().await;
        assert!(st.get_epoch_seed(&ec(5)).await.unwrap().is_none());
        st.put_epoch_seed(&ec(5), &[9u8; 32]).await.unwrap();
        assert_eq!(*st.get_epoch_seed(&ec(5)).await.unwrap().unwrap(), [9u8; 32]);

        let share = vec![0xAB; 487 * 1024];
        st.put_share("0xs1", &ec(5), &share).await.unwrap();
        assert_eq!(&**st.get_share("0xs1", &ec(5)).await.unwrap().unwrap(), &share[..]);
        assert!(st.get_share("0xs1", &ec(6)).await.unwrap().is_none());
        assert!(st.get_share("0xs2", &ec(5)).await.unwrap().is_none());

        st.put_pending("dkr/0xsession", b"meta").await.unwrap();
        assert_eq!(st.get_pending("dkr/0xsession").await.unwrap().as_deref(), Some(&b"meta"[..]));

        assert_eq!(st.epoch_changes().await, vec![ec(5)]);
        assert_eq!(st.share_ids(&ec(5)).await, vec!["0xs1".to_string()]);
        assert_eq!(st.pending_keys().await, vec!["dkr/0xsession".to_string()]);

        st.delete_share("0xs1", &ec(5)).await.unwrap();
        st.delete_epoch_seed(&ec(5)).await.unwrap();
        st.delete_pending("dkr/0xsession").await.unwrap();
        assert!(st.get_share("0xs1", &ec(5)).await.unwrap().is_none());
        assert!(st.get_epoch_seed(&ec(5)).await.unwrap().is_none());
        assert!(st.get_pending("dkr/0xsession").await.unwrap().is_none());
        assert!(st.epoch_changes().await.is_empty());
        assert!(st.pending_keys().await.is_empty());
        // Idempotent deletes.
        st.delete_share("0xs1", &ec(5)).await.unwrap();
    }

    #[tokio::test]
    async fn manifest_survives_reopen() {
        let (mem, st) = fresh().await;
        st.put_epoch_seed(&ec(1), &[1u8; 32]).await.unwrap();
        st.put_share("0xa", &ec(1), b"s").await.unwrap();
        drop(st);
        let st = PqState::open_encrypted(mem.clone(), &SK).await.unwrap();
        assert_eq!(st.epoch_changes().await, vec![ec(1)]);
        assert_eq!(st.share_ids(&ec(1)).await, vec!["0xa".to_string()]);
        // Wrong account key cannot read the manifest: fail loudly at open.
        assert!(PqState::open_encrypted(mem, &[4u8; 32]).await.is_err());
    }

    #[tokio::test]
    async fn gc_where_deletes_only_rejected_epoch_changes() {
        let (mem, st) = fresh().await;
        for b in [0u8, 3, 7, 9] {
            st.put_epoch_seed(&ec(b), &[b; 32]).await.unwrap();
            st.put_scratch(&ec(b), "x/1", b"x").await.unwrap();
        }
        st.put_share("0xa", &ec(7), b"a").await.unwrap();
        st.put_share("0xa", &ec(3), b"a").await.unwrap();
        st.put_pending("p", b"x").await.unwrap();
        let r = st.gc_where(|e| *e == ec(7) || e[0] > 8).await.unwrap();
        assert_eq!(r.seeds_deleted, vec![ec(0), ec(3)]);
        assert_eq!(r.shares_deleted, vec![("0xa".to_string(), ec(3))]);
        assert_eq!(r.scratch_deleted, vec![(ec(0), "x/1".to_string()), (ec(3), "x/1".to_string())]);
        assert_eq!(st.epoch_changes().await, vec![ec(7), ec(9)]);
        assert!(st.get_pending("p").await.unwrap().is_some());
        // Values are physically gone from the backend, not just the manifest.
        assert!(!mem.keys().iter().any(|k| k.contains(&"03".repeat(32))));
        // Idempotent, and survives reopen (manifest persisted).
        assert!(st.gc_where(|e| *e == ec(7) || e[0] > 8).await.unwrap().is_empty());
        drop(st);
        let st = PqState::open_encrypted(mem, &SK).await.unwrap();
        assert_eq!(st.epoch_changes().await, vec![ec(7), ec(9)]);
    }

    /// A ledger version is part of its epoch change: listed by `epoch_changes`, kept across
    /// reopen, deleted by `gc_where` with the rest.
    #[tokio::test]
    async fn ledger_version_round_trip() {
        let (mem, st) = fresh().await;
        assert_eq!(st.get_ledger_version(&ec(4)).await.unwrap(), None);
        st.put_ledger_version(&ec(4), 1_234_567_890_123).await.unwrap();
        st.put_epoch_seed(&ec(5), &[5u8; 32]).await.unwrap();
        st.put_ledger_version(&ec(5), 7).await.unwrap();
        assert_eq!(st.epoch_changes().await, vec![ec(4), ec(5)]);
        drop(st);
        let st = PqState::open_encrypted(mem, &SK).await.unwrap();
        assert_eq!(st.get_ledger_version(&ec(4)).await.unwrap(), Some(1_234_567_890_123));
        let r = st.gc_where(|e| *e != ec(5)).await.unwrap();
        assert_eq!((r.seeds_deleted, r.ledger_versions_deleted), (vec![ec(5)], vec![ec(5)]));
        assert_eq!(st.get_ledger_version(&ec(5)).await.unwrap(), None);
        assert_eq!(st.epoch_changes().await, vec![ec(4)]);
    }

    #[tokio::test]
    async fn scratch_round_trip() {
        let (_, st) = fresh().await;
        st.put_scratch(&ec(5), "vss/0xa/1", b"one").await.unwrap();
        st.put_scratch(&ec(5), "vss/0xa/2", b"two").await.unwrap();
        st.put_scratch(&ec(5), "dkr/0xb/y", b"y").await.unwrap();
        st.put_scratch(&ec(6), "vss/0xc/0", b"six").await.unwrap();
        assert_eq!(&**st.get_scratch(&ec(5), "vss/0xa/2").await.unwrap().unwrap(), b"two");
        assert_eq!(
            st.scratch_names(&ec(5), "vss/").await,
            vec!["vss/0xa/1".to_string(), "vss/0xa/2".to_string()]
        );
        assert_eq!(st.scratch_names(&ec(5), "").await.len(), 3);
        assert_eq!(st.epoch_changes().await, vec![ec(5), ec(6)]);
        st.delete_scratch_many(&ec(5), &["vss/0xa/1".into(), "vss/0xa/2".into()]).await.unwrap();
        assert!(st.get_scratch(&ec(5), "vss/0xa/1").await.unwrap().is_none());
        assert_eq!(st.scratch_names(&ec(5), "").await, vec!["dkr/0xb/y".to_string()]);
        let r = st.gc_where(|e| *e != ec(5)).await.unwrap();
        assert_eq!(r.scratch_deleted, vec![(ec(5), "dkr/0xb/y".to_string())]);
        assert!(st.get_scratch(&ec(6), "vss/0xc/0").await.unwrap().is_some());
        st.delete_scratch(&ec(6), "vss/0xc/0").await.unwrap();
        assert!(st.epoch_changes().await.is_empty());
    }

    #[tokio::test]
    async fn scratch_entries_across_epoch_changes() {
        let (_mem, st) = fresh().await;
        let a7 = format!("att/{}/", "07".repeat(32));
        let a8 = format!("att/{}/", "08".repeat(32));
        st.put_scratch(&ec(3), &format!("{a7}vss/ab/0"), b"a").await.unwrap();
        st.put_scratch(&ec(7), &format!("{a7}dkr-seed"), b"b").await.unwrap();
        st.put_scratch(&ec(7), "vss/cd/1", b"c").await.unwrap();
        st.put_scratch(&ec(3), &format!("{a8}dkr-seed"), b"d").await.unwrap();
        let e = st.scratch_entries(&a7).await;
        assert_eq!(e, vec![(ec(3), format!("{a7}vss/ab/0")), (ec(7), format!("{a7}dkr-seed"))]);
        st.delete_scratch_entries(&e).await.unwrap();
        assert!(st.scratch_entries(&a7).await.is_empty());
        assert!(st.get_scratch(&ec(3), &format!("{a7}vss/ab/0")).await.unwrap().is_none());
        assert!(st.get_scratch(&ec(7), "vss/cd/1").await.unwrap().is_some());
        assert_eq!(st.scratch_entries("att/").await.len(), 1);
    }

    #[tokio::test]
    async fn dangling_manifest_entry_is_harmless() {
        // Simulate a crash after the manifest write but before the value write.
        let (mem, st) = fresh().await;
        st.put_epoch_seed(&ec(1), &[1u8; 32]).await.unwrap();
        mem.delete(&seed_key(&ec(1))).await.unwrap();
        assert!(st.get_epoch_seed(&ec(1)).await.unwrap().is_none());
        assert_eq!(st.epoch_changes().await, vec![ec(1)]);
        assert_eq!(st.gc_where(|_| false).await.unwrap().seeds_deleted, vec![ec(1)]);
        assert!(st.epoch_changes().await.is_empty());
    }
}
