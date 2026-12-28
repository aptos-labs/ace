// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Typed layer over a [`StateStore`]: what the PQ protocols keep, by the role that keeps it and
//! the session it is about.
//!
//! **Session material** is addressed by `<role>/<session>/<item>`: `session` is the 32-byte
//! address of the on-chain session the item is about (written below as 64 lowercase hex digits,
//! `<S>`), `role` says which protocol kept it. A protocol reads any other protocol's items by
//! session address. Nothing in a key says which epoch an item belongs to. Instead, whoever starts
//! a protocol may give it a **tag** (an opaque string); the protocol writes it as the item `tag`
//! of every `<role>/<S>/` directory it writes, before the directory's first item. The maintainer
//! gives the tags a meaning and erases whole directories by tag ([`PqState::delete_session`]).
//! A directory without a tag is never erased by that rule.
//!
//! Key layout (all under `v1/`):
//!
//! | Item | Key |
//! |---|---|
//! | session material | `v1/<role>/<S>/<item>` (`<item>` may contain `/`), `v1/<role>/<S>/tag` |
//! | epoch seed (the epoch-change protocol's own state; `<ec>`: the attempt's session) | `v1/ec/<ec>/seed` |
//! | ledger version | `v1/ec/<ec>/ledger-version` |
//! | epoch index (`<N>`: epoch number, decimal) | `v1/epoch/<N>` |
//! | pending dealing | `v1/pending/<key>` |
//!
//! Queries list the store's directories, so several processes can share one store (a node that
//! runs its protocols as separate commands, a request handler on another machine). The layer keeps
//! no state of its own.
//!
//! **Ordering rule for callers.** Write the new epoch change's seed first, then delete old
//! ones.

use crate::{validate_key, StateStore};
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::sync::Arc;
use zeroize::Zeroizing;

const ROOT: &str = "v1";
const EPOCH_CHANGE_PREFIX: &str = "v1/ec/";
const PENDING_PREFIX: &str = "v1/pending/";
const EPOCH_INDEX_DIR: &str = "v1/epoch";
pub const EPOCH_SEED_LEN: usize = 32;
const LEDGER_VERSION_LEAF: &str = "ledger-version";
/// The item of a session directory that holds its tag.
const TAG_ITEM: &str = "tag";
const MAX_TAG_LEN: usize = 128;

/// An address: of a session, of an epoch change (the session of its attempt).
type Addr = [u8; 32];
type Ec = Addr;

/// Which protocol kept an item. The directory name is part of the stored layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The dealer of a VSS session: its dealing seed.
    VssDealers,
    /// A holder of a VSS session: the verified share at each of its positions.
    VssHolders,
    /// The dealer of a dual VSS session (an old holder of a DKR).
    DvssDealers,
    /// A holder of the first (old) segment of a dual VSS session.
    Dvss1stHolders,
    /// A holder of the second (new) segment of a dual VSS session.
    Dvss2ndHolders,
    /// A holder of a reconstruction: the aggregates it received and the reconstructed value.
    ReconPlayers,
    /// A worker's output of a DKG or DKR (its share of the secret), by the producing session.
    Shares,
}

impl Role {
    pub const ALL: [Role; 7] = [
        Role::VssDealers,
        Role::VssHolders,
        Role::DvssDealers,
        Role::Dvss1stHolders,
        Role::Dvss2ndHolders,
        Role::ReconPlayers,
        Role::Shares,
    ];

    pub fn dir(self) -> &'static str {
        match self {
            Role::VssDealers => "vss-dealers",
            Role::VssHolders => "vss-holders",
            Role::DvssDealers => "dvss-dealers",
            Role::Dvss1stHolders => "dvss-1st-holders",
            Role::Dvss2ndHolders => "dvss-2nd-holders",
            Role::ReconPlayers => "recon-players",
            Role::Shares => "shares",
        }
    }
}

/// `bytes` as lowercase hex digits, the form used in keys.
fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `ec` as 64 lowercase hex digits, the form used in keys.
pub fn epoch_change_hex(ec: &Ec) -> String {
    hex_of(ec)
}

fn parse_addr_hex(s: &str) -> Option<Addr> {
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

fn session_dir(role: Role, session: &Addr) -> String {
    format!("{ROOT}/{}/{}", role.dir(), hex_of(session))
}

fn item_key(role: Role, session: &Addr, item: &str) -> Result<String> {
    if item == TAG_ITEM {
        bail!("{TAG_ITEM:?} is reserved for the tag of a session directory");
    }
    let k = format!("{}/{item}", session_dir(role, session));
    validate_key(&k).with_context(|| format!("invalid item name {item:?}"))?;
    Ok(k)
}

fn tag_key(role: Role, session: &Addr) -> String {
    format!("{}/{TAG_ITEM}", session_dir(role, session))
}

fn epoch_index_key(epoch: u64) -> String {
    format!("{EPOCH_INDEX_DIR}/{epoch}")
}

fn pending_key(key: &str) -> Result<String> {
    let k = format!("{PENDING_PREFIX}{key}");
    validate_key(&k).with_context(|| format!("invalid pending-dealing key {key:?}"))?;
    Ok(k)
}

#[derive(Debug, PartialEq, Eq)]
enum Parsed<'a> {
    Seed { ec: Ec },
    LedgerVersion { ec: Ec },
    Pending { key: &'a str },
    Unknown,
}

impl Parsed<'_> {
    fn epoch_change(&self) -> Option<Ec> {
        match self {
            Parsed::Seed { ec } | Parsed::LedgerVersion { ec } => Some(*ec),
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
    let Some(ec) = parse_addr_hex(ec_s) else { return Parsed::Unknown };
    match tail {
        "seed" => Parsed::Seed { ec },
        LEDGER_VERSION_LEAF => Parsed::LedgerVersion { ec },
        _ => Parsed::Unknown,
    }
}

/// What the request path needs to serve epoch `N`: the epoch change that set it up (whose seed
/// gives the node's key) and, for each secret of the epoch, the session whose output is the
/// node's share of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EpochIndex {
    pub epoch_change: Ec,
    /// `(keypair id, producing session)`.
    pub secrets: Vec<(Addr, Addr)>,
}

impl EpochIndex {
    /// `ec (32) ‖ count (u32 BE) ‖ count × (keypair id (32) ‖ session (32))`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(36 + 64 * self.secrets.len());
        out.extend_from_slice(&self.epoch_change);
        out.extend_from_slice(&(self.secrets.len() as u32).to_be_bytes());
        for (kid, session) in &self.secrets {
            out.extend_from_slice(kid);
            out.extend_from_slice(session);
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() < 36 {
            bail!("epoch index entry has length {}, expected at least 36", b.len());
        }
        let count = u32::from_be_bytes(b[32..36].try_into().expect("4 bytes")) as usize;
        if b.len() != 36 + 64 * count {
            bail!("epoch index entry has length {} for {count} secrets", b.len());
        }
        let secrets = b[36..]
            .chunks_exact(64)
            .map(|c| (c[..32].try_into().expect("32 bytes"), c[32..].try_into().expect("32 bytes")))
            .collect();
        Ok(EpochIndex { epoch_change: b[..32].try_into().expect("32 bytes"), secrets })
    }

    /// The session whose output is this node's share of `keypair_id` in the epoch.
    pub fn session_of(&self, keypair_id: &Addr) -> Option<Addr> {
        self.secrets.iter().find(|(k, _)| k == keypair_id).map(|(_, s)| *s)
    }
}

/// Outcome of a [`PqState::gc_where`] pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    pub seeds_deleted: Vec<[u8; 32]>,
    /// Epoch changes whose ledger version was deleted.
    pub ledger_versions_deleted: Vec<[u8; 32]>,
}

impl GcReport {
    pub fn is_empty(&self) -> bool {
        self.seeds_deleted.is_empty() && self.ledger_versions_deleted.is_empty()
    }
}

/// Typed PQ state over a raw store. Holds no state of its own: every query reads the store.
pub struct PqState {
    store: Arc<dyn StateStore>,
}

impl PqState {
    /// Typed state over a raw store.
    pub async fn open(store: Arc<dyn StateStore>) -> Result<Self> {
        Ok(PqState { store })
    }

    /// Seed of the share key registered for epoch change `ec`.
    pub async fn put_epoch_seed(&self, ec: &[u8; 32], seed: &[u8; EPOCH_SEED_LEN]) -> Result<()> {
        self.store.put(&seed_key(ec), seed).await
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

    /// Ledger version of the network snapshot from which this node learned of epoch change
    /// `ec`, written before the node stores any material for `ec`. Deleted with `ec`'s seed. An
    /// epoch change may be erased only on a snapshot at least this new.
    pub async fn put_ledger_version(&self, ec: &[u8; 32], version: u64) -> Result<()> {
        self.store.put(&ledger_version_key(ec), &version.to_le_bytes()).await
    }

    pub async fn get_ledger_version(&self, ec: &[u8; 32]) -> Result<Option<u64>> {
        let Some(v) = self.store.get(&ledger_version_key(ec)).await? else { return Ok(None) };
        let Ok(b) = <[u8; 8]>::try_from(v.as_slice()) else {
            bail!("epoch change {} ledger version has length {}, expected 8", epoch_change_hex(ec), v.len());
        };
        Ok(Some(u64::from_le_bytes(b)))
    }

    /// Item `item` of `session`'s directory under `role`. With a `tag`, the directory's `tag` is
    /// written first (also when the directory exists: it is small), so a directory with an item
    /// always has its tag. `item` may contain `/`.
    pub async fn put_item(&self, role: Role, session: &Addr, tag: Option<&str>, item: &str, blob: &[u8]) -> Result<()> {
        let key = item_key(role, session, item)?;
        if let Some(tag) = tag {
            if tag.is_empty() || tag.len() > MAX_TAG_LEN {
                bail!("a tag must be 1..={MAX_TAG_LEN} bytes, got {}", tag.len());
            }
            self.store.put(&tag_key(role, session), tag.as_bytes()).await?;
        }
        self.store.put(&key, blob).await
    }

    pub async fn get_item(&self, role: Role, session: &Addr, item: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.store.get(&item_key(role, session, item)?).await?.map(Zeroizing::new))
    }

    /// The tag of `session`'s directory under `role`; `None`: no directory, or one without a tag.
    pub async fn get_tag(&self, role: Role, session: &Addr) -> Result<Option<String>> {
        let Some(v) = self.store.get(&tag_key(role, session)).await? else { return Ok(None) };
        Ok(Some(String::from_utf8(v).context("a session directory's tag is not UTF-8")?))
    }

    /// The sessions with a directory under `role`, ascending.
    pub async fn sessions(&self, role: Role) -> Result<Vec<Addr>> {
        let prefix = format!("{ROOT}/{}/", role.dir());
        let set: BTreeSet<Addr> = self
            .store
            .list(&format!("{ROOT}/{}", role.dir()))
            .await?
            .iter()
            .filter_map(|k| parse_addr_hex(k.strip_prefix(&prefix)?.split('/').next()?))
            .collect();
        Ok(set.into_iter().collect())
    }

    /// Delete everything under `role`'s directory of `session`: the items, then the tag. Returns
    /// the number of entries found.
    pub async fn delete_session(&self, role: Role, session: &Addr) -> Result<usize> {
        let dir = session_dir(role, session);
        let tag = tag_key(role, session);
        let keys = self.store.list(&dir).await?;
        for k in keys.iter().filter(|k| **k != tag) {
            self.store.delete(k).await?;
        }
        self.store.delete(&tag).await?;
        Ok(keys.len())
    }

    /// What serves requests for epoch `epoch`. The maintainer keeps these entries for the epochs
    /// it serves and deletes the others.
    pub async fn put_epoch_index(&self, epoch: u64, entry: &EpochIndex) -> Result<()> {
        self.store.put(&epoch_index_key(epoch), &entry.to_bytes()).await
    }

    pub async fn get_epoch_index(&self, epoch: u64) -> Result<Option<EpochIndex>> {
        let Some(v) = self.store.get(&epoch_index_key(epoch)).await? else { return Ok(None) };
        EpochIndex::from_bytes(&v).with_context(|| format!("epoch index of epoch {epoch}")).map(Some)
    }

    pub async fn delete_epoch_index(&self, epoch: u64) -> Result<()> {
        self.store.delete(&epoch_index_key(epoch)).await
    }

    /// The epochs that have an index entry, ascending.
    pub async fn indexed_epochs(&self) -> Result<Vec<u64>> {
        let keys = self.store.list(EPOCH_INDEX_DIR).await?;
        let mut epochs: Vec<u64> = keys.iter().filter_map(|k| k.rsplit('/').next()?.parse().ok()).collect();
        epochs.sort_unstable();
        Ok(epochs)
    }

    /// Opaque pending-dealing metadata, not scoped to an epoch change.
    pub async fn put_pending(&self, key: &str, blob: &[u8]) -> Result<()> {
        self.store.put(&pending_key(key)?, blob).await
    }

    pub async fn get_pending(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.store.get(&pending_key(key)?).await
    }

    pub async fn delete_pending(&self, key: &str) -> Result<()> {
        self.store.delete(&pending_key(key)?).await
    }

    /// Epoch changes that have a seed or a ledger version recorded, ascending by id.
    pub async fn epoch_changes(&self) -> Result<Vec<[u8; 32]>> {
        let keys = self.store.list(ROOT).await?;
        let set: BTreeSet<Ec> = keys.iter().filter_map(|k| parse_key(k).epoch_change()).collect();
        Ok(set.into_iter().collect())
    }

    /// Pending-dealing keys, ascending.
    pub async fn pending_keys(&self) -> Result<Vec<String>> {
        Ok(self
            .store
            .list(ROOT)
            .await?
            .iter()
            .filter_map(|k| match parse_key(k) {
                Parsed::Pending { key } => Some(key.to_string()),
                _ => None,
            })
            .collect())
    }

    /// Delete the seed and the ledger version of every epoch change that fails `keep`.
    /// Pending-dealing blobs and session material are left alone.
    pub async fn gc_where(&self, keep: impl Fn(&[u8; 32]) -> bool) -> Result<GcReport> {
        let mut report = GcReport::default();
        let mut doomed = Vec::new();
        for k in self.store.list(ROOT).await?.iter() {
            match parse_key(k) {
                Parsed::Seed { ec } if !keep(&ec) => report.seeds_deleted.push(ec),
                Parsed::LedgerVersion { ec } if !keep(&ec) => report.ledger_versions_deleted.push(ec),
                _ => continue,
            }
            doomed.push(k.clone());
        }
        for k in &doomed {
            self.store.delete(k).await?;
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemoryStore, MAX_KEY_LEN};

    fn a(b: u8) -> Addr {
        [b; 32]
    }

    async fn fresh() -> (Arc<MemoryStore>, PqState) {
        let mem = Arc::new(MemoryStore::new());
        let st = PqState::open(mem.clone()).await.unwrap();
        (mem, st)
    }

    #[test]
    fn key_layout_round_trips() {
        let h7 = "07".repeat(32);
        assert_eq!(seed_key(&a(7)), format!("v1/ec/{h7}/seed"));
        assert_eq!(parse_key(&seed_key(&a(7))), Parsed::Seed { ec: a(7) });
        assert_eq!(ledger_version_key(&a(7)), format!("v1/ec/{h7}/ledger-version"));
        assert_eq!(parse_key(&ledger_version_key(&a(7))), Parsed::LedgerVersion { ec: a(7) });
        assert_eq!(parse_key("v1/pending/x/y"), Parsed::Pending { key: "x/y" });
        assert_eq!(parse_key("v1/manifest"), Parsed::Unknown);
        assert_eq!(parse_key(&format!("v1/ec/{}/seed", "AB".repeat(32))), Parsed::Unknown);
        assert_eq!(parse_key("v1/ec/07/seed"), Parsed::Unknown);
        assert_eq!(
            item_key(Role::VssHolders, &a(3), "vss/2").unwrap(),
            format!("v1/vss-holders/{}/vss/2", "03".repeat(32))
        );
        assert!(item_key(Role::VssHolders, &a(3), "tag").is_err(), "the tag item is reserved");
        assert!(item_key(Role::VssHolders, &a(3), "a//b").is_err());
        assert!(pending_key("").is_err());
    }

    /// The longest item the network node stores fits [`MAX_KEY_LEN`].
    #[test]
    fn longest_item_fits() {
        let k = item_key(Role::Dvss1stHolders, &a(0xcd), "vss/65535").unwrap();
        assert!(k.len() <= MAX_KEY_LEN, "{} > {MAX_KEY_LEN}", k.len());
    }

    #[tokio::test]
    async fn items_are_addressed_by_role_and_session_and_carry_their_tag() {
        let (_, st) = fresh().await;
        assert_eq!(st.get_item(Role::VssHolders, &a(1), "vss/0").await.unwrap(), None);
        st.put_item(Role::VssHolders, &a(1), Some("ec-3"), "vss/0", b"share").await.unwrap();
        st.put_item(Role::VssHolders, &a(1), Some("ec-3"), "vss/2", b"share2").await.unwrap();
        st.put_item(Role::VssDealers, &a(1), None, "dealing-seed", b"seed").await.unwrap();
        assert_eq!(&**st.get_item(Role::VssHolders, &a(1), "vss/0").await.unwrap().unwrap(), b"share");
        assert_eq!(st.get_tag(Role::VssHolders, &a(1)).await.unwrap().as_deref(), Some("ec-3"));
        assert_eq!(st.get_tag(Role::VssDealers, &a(1)).await.unwrap(), None, "no tag given: none written");
        assert_eq!(st.sessions(Role::VssHolders).await.unwrap(), vec![a(1)]);
        assert!(st.sessions(Role::Shares).await.unwrap().is_empty());
        assert!(st.put_item(Role::VssHolders, &a(1), Some(""), "vss/1", b"x").await.is_err());
    }

    #[tokio::test]
    async fn delete_session_removes_the_whole_directory_and_only_it() {
        let (mem, st) = fresh().await;
        st.put_item(Role::ReconPlayers, &a(5), Some("t"), "agg/1", b"x").await.unwrap();
        st.put_item(Role::ReconPlayers, &a(5), Some("t"), "result", b"y").await.unwrap();
        st.put_item(Role::ReconPlayers, &a(6), Some("t"), "result", b"z").await.unwrap();
        st.put_item(Role::Shares, &a(5), Some("t"), "my-result", b"w").await.unwrap();
        assert_eq!(st.delete_session(Role::ReconPlayers, &a(5)).await.unwrap(), 3);
        assert_eq!(st.sessions(Role::ReconPlayers).await.unwrap(), vec![a(6)]);
        assert_eq!(st.get_tag(Role::ReconPlayers, &a(5)).await.unwrap(), None);
        assert!(st.get_item(Role::Shares, &a(5), "my-result").await.unwrap().is_some());
        assert_eq!(mem.keys().len(), 4);
    }

    #[tokio::test]
    async fn epoch_index_round_trips_and_is_not_an_epoch_change() {
        let (_, st) = fresh().await;
        assert_eq!(st.get_epoch_index(4).await.unwrap(), None);
        let entry = EpochIndex { epoch_change: a(7), secrets: vec![(a(1), a(11)), (a(2), a(12))] };
        st.put_epoch_index(4, &entry).await.unwrap();
        st.put_epoch_index(12, &EpochIndex { epoch_change: a(8), secrets: vec![] }).await.unwrap();
        assert_eq!(st.get_epoch_index(4).await.unwrap(), Some(entry.clone()));
        assert_eq!(entry.session_of(&a(2)), Some(a(12)));
        assert_eq!(entry.session_of(&a(3)), None);
        assert_eq!(st.indexed_epochs().await.unwrap(), vec![4, 12]);
        assert!(st.epoch_changes().await.unwrap().is_empty(), "an index entry holds no epoch change's seed");
        assert!(st.gc_where(|_| false).await.unwrap().is_empty(), "gc leaves the index to its owner");
        st.delete_epoch_index(4).await.unwrap();
        assert_eq!(st.indexed_epochs().await.unwrap(), vec![12]);
        assert!(EpochIndex::from_bytes(&entry.to_bytes()[..40]).is_err());
    }

    #[tokio::test]
    async fn seed_round_trip_and_gc() {
        let (_, st) = fresh().await;
        st.put_epoch_seed(&a(1), &[1u8; 32]).await.unwrap();
        st.put_epoch_seed(&a(2), &[2u8; 32]).await.unwrap();
        st.put_ledger_version(&a(1), 77).await.unwrap();
        st.put_item(Role::Shares, &a(9), Some("x"), "my-result", b"s").await.unwrap();
        assert_eq!(st.epoch_changes().await.unwrap(), vec![a(1), a(2)]);
        assert_eq!(*st.get_epoch_seed(&a(2)).await.unwrap().unwrap(), [2u8; 32]);
        assert_eq!(st.get_ledger_version(&a(1)).await.unwrap(), Some(77));
        let r = st.gc_where(|e| *e == a(2)).await.unwrap();
        assert_eq!(r.seeds_deleted, vec![a(1)]);
        assert_eq!(r.ledger_versions_deleted, vec![a(1)]);
        assert!(st.get_epoch_seed(&a(1)).await.unwrap().is_none());
        assert!(
            st.get_item(Role::Shares, &a(9), "my-result").await.unwrap().is_some(),
            "session material is not gc'd by epoch change"
        );
    }

    #[tokio::test]
    async fn pending_round_trips() {
        let (_, st) = fresh().await;
        st.put_pending("dkr/0xsession", b"p").await.unwrap();
        assert_eq!(st.pending_keys().await.unwrap(), vec!["dkr/0xsession".to_string()]);
        assert_eq!(st.get_pending("dkr/0xsession").await.unwrap().as_deref(), Some(&b"p"[..]));
        st.delete_pending("dkr/0xsession").await.unwrap();
        assert!(st.pending_keys().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn two_states_share_one_store() {
        let mem = Arc::new(MemoryStore::new());
        let a_state = PqState::open(mem.clone()).await.unwrap();
        let b_state = PqState::open(mem).await.unwrap();
        a_state.put_item(Role::Shares, &a(4), Some("t"), "my-result", b"s").await.unwrap();
        assert_eq!(b_state.sessions(Role::Shares).await.unwrap(), vec![a(4)]);
        b_state.delete_session(Role::Shares, &a(4)).await.unwrap();
        assert!(a_state.get_item(Role::Shares, &a(4), "my-result").await.unwrap().is_none());
    }
}
