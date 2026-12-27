// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! What the request path is answered from: this node's epoch decryption keys and PQ shares,
//! read from the state store.
//!
//! The request path and the maintainer share nothing but the store, so they can run in one
//! process, in two, or on two machines (`--state-store` names a backend several processes may
//! open, `ace-state-store`). The protocols write a seed per epoch change and a share per secret
//! under it, and erase them when the epoch change is no longer needed (`pq::retention`); a
//! request is served from whatever is in the store.
//!
//! **PQ epoch keys.** Each epoch change this node registered a key for has a seed; its X-Wing
//! decryption key is derived from it (protocols.md §6.5). A request envelope is opened with one of
//! them, which names the epoch change the request is for.
//!
//! **PQ shares.** A share is ≈ 538 KiB and never changes under its `(keypair_id, epoch change)`;
//! its record carries the usage mask of its secret, which the protocol read from the chain when
//! it created the share. No share means the node sits out of that secret, whether it is outside
//! the committee or has not finished a resharing yet.
//!
//! Reads are cached for [`CACHE_TTL`], a read that found nothing for [`MISS_TTL`]: a key or share
//! erased from the store is still served for the first, and one just written is served after the
//! second.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use ace_state_store::PqState;
use vss_common::pke_xwing;

use crate::pq::keys::share_dk;
use crate::pq::shares::{held_epoch_changes, load_share};
use crate::pq::types::{parse_addr, Addr};

/// How long a read of the store is reused.
pub const CACHE_TTL: Duration = Duration::from_secs(5);

/// How long the list of epoch changes, and a read that found nothing, is reused: short, so a key
/// or share written just now serves soon.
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

/// `(keypair_id as 0x-hex, epoch change)`.
pub type PqShareKey = (String, [u8; 32]);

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
    held: Option<Cached<Arc<Vec<Addr>>>>,
    keys: HashMap<Addr, Cached<Option<Arc<pke_xwing::DecryptionKey>>>>,
    shares: HashMap<PqShareKey, Cached<Option<PqShareEntry>>>,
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
    /// The epoch changes the node holds material of, in a fixed order. Some hold no seed (a
    /// failed attempt's leftovers, a retired epoch's shares): [`RequestSecrets::epoch_dk`] says.
    async fn epoch_changes(&self) -> Result<Arc<Vec<Addr>>>;
    /// This worker's X-Wing decryption key for epoch change `ec`; `None` if it holds no seed.
    async fn epoch_dk(&self, ec: &Addr) -> Result<Option<Arc<pke_xwing::DecryptionKey>>>;
    /// This worker's share of `keypair_id` (a normalized `0x…` address) stored under `ec`.
    async fn share(&self, keypair_id: &str, ec: &Addr) -> Result<Option<PqShareEntry>>;
}

#[async_trait::async_trait]
impl RequestSecrets for StoreSecrets {
    async fn epoch_changes(&self) -> Result<Arc<Vec<Addr>>> {
        if let Some((at, held)) = &self.cache.lock().unwrap().held {
            if at.elapsed() < MISS_TTL {
                return Ok(held.clone());
            }
        }
        let held = Arc::new(held_epoch_changes(&self.store).await.context("list the epoch changes in the state store")?);
        self.cache.lock().unwrap().held = Some((Instant::now(), held.clone()));
        Ok(held)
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

    async fn share(&self, keypair_id: &str, ec: &Addr) -> Result<Option<PqShareEntry>> {
        let key = (keypair_id.to_string(), *ec);
        if let Some((at, entry)) = self.cache.lock().unwrap().shares.get(&key) {
            if at.elapsed() < ttl(entry.is_some()) {
                return Ok(entry.clone());
            }
        }
        let addr = parse_addr(keypair_id).map_err(|e| anyhow!("keypair id {keypair_id}: {e:#}"))?;
        let entry = load_share(&self.store, &addr, ec)
            .await
            .context("read the share")?
            .map(|r| PqShareEntry::new(r.share, r.expected_usage));
        let mut cache = self.cache.lock().unwrap();
        cache.shares.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
        cache.shares.insert(key, (Instant::now(), entry.clone()));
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
    use crate::pq::shares::encode_share_record;
    use crate::pq::types::addr_hex;
    use ace_state_store::MemoryStore;

    async fn store() -> Arc<PqState> {
        Arc::new(PqState::open(Arc::new(MemoryStore::new())).await.unwrap())
    }

    #[tokio::test]
    async fn serves_what_the_store_holds_and_nothing_else() {
        let st = store().await;
        let secrets = StoreSecrets::new(st.clone());
        let (ec, kid) = ([5u8; 32], [9u8; 32]);
        assert!(secrets.epoch_dk(&ec).await.unwrap().is_none());
        assert!(secrets.share(&addr_hex(&kid), &ec).await.unwrap().is_none());

        st.put_epoch_seed(&ec, &[1u8; 32]).await.unwrap();
        let poly = pilvi::DualPolynomial::from_seed(&[1u8; 32], 2, 1).unwrap();
        let share = poly.eval_old(3).unwrap();
        st.put_share(&addr_hex(&kid), &ec, &encode_share_record(&[7u8; 32], 16, &share)).await.unwrap();

        let fresh = StoreSecrets::new(st);
        assert!(fresh.epoch_dk(&ec).await.unwrap().is_some());
        let entry = fresh.share(&addr_hex(&kid), &ec).await.unwrap().unwrap();
        assert_eq!((entry.slot(), entry.expected_usage), (share.index(), 16));
        assert_eq!(fresh.epoch_changes().await.unwrap().as_slice(), &[ec]);
        assert!(fresh.share(&addr_hex(&kid), &[6u8; 32]).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_second_process_sees_a_share_the_first_wrote() {
        let mem = Arc::new(MemoryStore::new());
        let writer = PqState::open(mem.clone()).await.unwrap();
        let reader = StoreSecrets::new(Arc::new(PqState::open(mem).await.unwrap()));
        let (ec, kid) = ([5u8; 32], [9u8; 32]);
        assert!(reader.share(&addr_hex(&kid), &ec).await.unwrap().is_none());
        let share = pilvi::DualPolynomial::from_seed(&[1u8; 32], 2, 1).unwrap().eval_old(3).unwrap();
        writer.put_share(&addr_hex(&kid), &ec, &encode_share_record(&[7u8; 32], 16, &share)).await.unwrap();
        // The earlier miss is reused until it expires, never longer.
        assert!(reader.share(&addr_hex(&kid), &ec).await.unwrap().is_none());
        tokio::time::sleep(MISS_TTL + Duration::from_millis(50)).await;
        assert!(reader.share(&addr_hex(&kid), &ec).await.unwrap().is_some());
    }
}
