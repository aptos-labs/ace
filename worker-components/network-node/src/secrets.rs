// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! What the request path is answered from: this node's epoch decryption keys and PQ shares,
//! read from the state store.
//!
//! The request path and the maintainer share nothing but the store, so they can run in one
//! process, in two, or on two machines (`--state-store` names a backend several processes may
//! open, `ace-state-store`). The protocols write a seed per epoch change and a share per DKG or
//! DKR session, and the maintainer erases them when they are no longer needed (`pq::retention`);
//! a request is served from whatever is in the store.
//!
//! **PQ epoch keys.** A request names the epoch it is for. The store's epoch index
//! (`v1/epoch/<N>`, kept by the maintainer) says which epoch change set that epoch up and, for
//! each secret of the epoch, which session produced this node's share of it. That epoch change's
//! seed gives the node's X-Wing decryption key (protocols.md §6.5).
//!
//! **PQ shares.** A share is ≈ 538 KiB and never changes under its producing session; its record
//! carries the usage mask of its secret, which the protocol read from the chain when it created
//! the share. No share means the node sits out of that secret, whether it is outside the
//! committee or has not finished a resharing yet.
//!
//! Reads are cached for [`CACHE_TTL`], a read that found nothing for [`MISS_TTL`]: a key or share
//! erased from the store is still served for the first, and one just written is served after the
//! second.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use ace_state_store::{EpochIndex, PqState};
use vss_common::pke_xwing;

use crate::pq::keys::share_dk;
use crate::pq::shares::load_share;
use crate::pq::types::Addr;

/// How long a read of the store is reused.
pub const CACHE_TTL: Duration = Duration::from_secs(5);

/// How long a read that found nothing is reused: short, so an index entry, key or share written
/// just now serves soon.
const MISS_TTL: Duration = Duration::from_secs(1);

/// One PQ share this worker holds, with the on-chain usage mask of its secret.
#[derive(Clone)]
pub struct PqShareEntry {
    pub share: Arc<pilvi::Share>,
    pub expected_usage: u64,
}

impl PqShareEntry {
    pub fn new(share: pilvi::Share, expected_usage: u64) -> Self {
        PqShareEntry { share: Arc::new(share), expected_usage }
    }

    pub fn slot(&self) -> u8 {
        self.share.index()
    }
}

impl std::fmt::Debug for PqShareEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqShareEntry")
            .field("slot", &self.slot())
            .field("expected_usage", &self.expected_usage)
            .finish_non_exhaustive()
    }
}

type Cached<T> = (Instant, T);

fn ttl(found: bool) -> Duration {
    if found {
        CACHE_TTL
    } else {
        MISS_TTL
    }
}

#[derive(Default)]
struct Cache {
    epochs: HashMap<u64, Cached<Option<EpochIndex>>>,
    keys: HashMap<Addr, Cached<Option<Arc<pke_xwing::DecryptionKey>>>>,
    shares: HashMap<Addr, Cached<Option<PqShareEntry>>>,
}

/// The node's request secrets, read from the state store.
pub struct StoreSecrets {
    store: Arc<PqState>,
    cache: Mutex<Cache>,
}

impl StoreSecrets {
    pub fn new(store: Arc<PqState>) -> Self {
        StoreSecrets { store, cache: Mutex::default() }
    }
}

/// What the request path reads: the node's epoch keys and shares.
#[async_trait::async_trait]
pub trait RequestSecrets: Send + Sync {
    /// What the node serves for epoch `epoch`: the epoch change that set it up and the session
    /// behind each secret's share; `None` if the node serves no such epoch.
    async fn epoch_index(&self, epoch: u64) -> Result<Option<EpochIndex>>;
    /// This worker's X-Wing decryption key for epoch change `ec`; `None` if it holds no seed.
    async fn epoch_dk(&self, ec: &Addr) -> Result<Option<Arc<pke_xwing::DecryptionKey>>>;
    /// This worker's share of the output of DKG or DKR session `session`.
    async fn share(&self, session: &Addr) -> Result<Option<PqShareEntry>>;
}

#[async_trait::async_trait]
impl RequestSecrets for StoreSecrets {
    async fn epoch_index(&self, epoch: u64) -> Result<Option<EpochIndex>> {
        if let Some((at, entry)) = self.cache.lock().unwrap().epochs.get(&epoch) {
            if at.elapsed() < ttl(entry.is_some()) {
                return Ok(entry.clone());
            }
        }
        let entry = self.store.get_epoch_index(epoch).await.context("read the epoch index")?;
        let mut cache = self.cache.lock().unwrap();
        cache.epochs.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
        cache.epochs.insert(epoch, (Instant::now(), entry.clone()));
        Ok(entry)
    }

    async fn epoch_dk(&self, ec: &Addr) -> Result<Option<Arc<pke_xwing::DecryptionKey>>> {
        if let Some((at, dk)) = self.cache.lock().unwrap().keys.get(ec) {
            if at.elapsed() < ttl(dk.is_some()) {
                return Ok(dk.clone());
            }
        }
        let dk = share_dk(&self.store, ec).await.context("read the epoch seed")?.map(Arc::new);
        let mut cache = self.cache.lock().unwrap();
        cache.keys.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
        cache.keys.insert(*ec, (Instant::now(), dk.clone()));
        Ok(dk)
    }

    async fn share(&self, session: &Addr) -> Result<Option<PqShareEntry>> {
        if let Some((at, entry)) = self.cache.lock().unwrap().shares.get(session) {
            if at.elapsed() < ttl(entry.is_some()) {
                return Ok(entry.clone());
            }
        }
        let entry = load_share(&self.store, session)
            .await
            .context("read the share")?
            .map(|r| PqShareEntry::new(r.share, r.expected_usage));
        let mut cache = self.cache.lock().unwrap();
        cache.shares.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
        cache.shares.insert(*session, (Instant::now(), entry.clone()));
        Ok(entry)
    }
}

/// `0x` + 64 lowercase hex digits.
pub fn epoch_change_str(ec: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(ec))
}

/// Parse an epoch change written as `0x` + 64 hex digits (the `0x` is optional).
pub fn parse_epoch_change(s: &str) -> Result<[u8; 32]> {
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.len() != 64 {
        return Err(anyhow!("epoch change {s:?} must be 64 hex digits"));
    }
    let b = hex::decode(h).with_context(|| format!("epoch change {s:?}"))?;
    Ok(b.try_into().expect("64 hex digits are 32 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::shares::store_share;
    use ace_state_store::{MemoryStore, Role};

    async fn store() -> Arc<PqState> {
        Arc::new(PqState::open(Arc::new(MemoryStore::new())).await.unwrap())
    }

    fn a_share() -> pilvi::Share {
        pilvi::DualPolynomial::from_seed(&[1u8; 32], 2, 1).unwrap().eval_old(3).unwrap()
    }

    #[tokio::test]
    async fn serves_what_the_store_holds_and_nothing_else() {
        let st = store().await;
        let secrets = StoreSecrets::new(st.clone());
        let (ec, session) = ([5u8; 32], [8u8; 32]);
        assert!(secrets.epoch_dk(&ec).await.unwrap().is_none());
        assert!(secrets.share(&session).await.unwrap().is_none());
        assert!(secrets.epoch_index(3).await.unwrap().is_none());

        let share = a_share();
        st.put_epoch_seed(&ec, &[1u8; 32]).await.unwrap();
        store_share(&st, Some("t"), &session, 16, &share).await.unwrap();
        let index = EpochIndex { epoch_change: ec, secrets: vec![([9u8; 32], session)] };
        st.put_epoch_index(3, &index).await.unwrap();

        let fresh = StoreSecrets::new(st);
        assert!(fresh.epoch_dk(&ec).await.unwrap().is_some());
        let entry = fresh.share(&session).await.unwrap().unwrap();
        assert_eq!((entry.slot(), entry.expected_usage), (share.index(), 16));
        assert_eq!(fresh.epoch_index(3).await.unwrap(), Some(index));
        assert_eq!(fresh.epoch_index(4).await.unwrap(), None);
        assert!(fresh.share(&[6u8; 32]).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_second_process_sees_a_share_the_first_wrote() {
        let mem = Arc::new(MemoryStore::new());
        let writer = PqState::open(mem.clone()).await.unwrap();
        let reader = StoreSecrets::new(Arc::new(PqState::open(mem).await.unwrap()));
        let session = [9u8; 32];
        assert!(reader.share(&session).await.unwrap().is_none());
        store_share(&writer, None, &session, 16, &a_share()).await.unwrap();
        // The earlier miss is reused until it expires, never longer.
        assert!(reader.share(&session).await.unwrap().is_none());
        tokio::time::sleep(MISS_TTL + Duration::from_millis(50)).await;
        assert!(reader.share(&session).await.unwrap().is_some());
        let _ = Role::Shares;
    }
}
