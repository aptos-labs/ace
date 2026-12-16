// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Caps on one node's concurrent chain traffic.
//!
//! The node works on all its sessions at once (`node/work.rs`), so a transition with several PQ
//! secrets would otherwise put hundreds of requests in flight against the node's RPC endpoint.
//! [`LimitedChain`] wraps the node's [`PqChain`] and bounds, per node:
//!
//! - reads in flight (views, resources, ledger info): [`ChainLimits::reads`];
//! - transactions in flight, in two budgets, so that a dealer's reveal path (the only bulk
//!   writer) never takes a slot an ACK needs: [`ChainLimits::writes`] for ACKs, commits,
//!   touches, digests and key registration, [`ChainLimits::reveal_writes`] for
//!   `on_dealer_upload_z` / `on_dealer_reveal`.
//!
//! A transaction holds its slot until it has committed (`AptosRpc::submit_txn` waits for that and
//! polls the transaction every 500 ms meanwhile). A call that reads several views one after
//! another (e.g. `vss_revealed_opening`) holds one read slot. Slots are handed out in request
//! order, so nothing waits behind more than the work queued before it.

use super::chain::{PqChain, PqDkgSession, PqDkrSession, PqVssSession, SessionKind};
use super::types::Addr;
use super::vss::Reveal;
use anyhow::{anyhow, Result};
use std::future::Future;
use std::sync::Arc;
use tokio::sync::Semaphore;
use vss_common::pke_xwing;

/// Per-node caps on chain requests in flight.
#[derive(Clone, Copy, Debug)]
pub struct ChainLimits {
    /// Reads in flight. A tick reads each DKG / DKR and each VSS session this node still works
    /// on, about 21 reads per PQ secret at n = 20 (the DKR and its 20 dual sessions), so 16 at a
    /// time take a few read round trips per secret.
    pub reads: usize,
    /// Transactions in flight other than the reveal path. At n = 20 a node in both committees
    /// of a DKR owes 40 ACKs per PQ secret: 16 at a time send them in 3 rounds of commits, and
    /// those of k secrets in ⌈40k/16⌉ rounds.
    pub writes: usize,
    /// Reveal-path transactions in flight. A dual session's reveal path at n = n' = 20 is z (at
    /// most 3 transactions, in order), then up to 12 openings of 11 transactions each (each
    /// opening in order, the openings in parallel): 135 transactions, with 8 at a time in about
    /// 3 + ⌈132/8⌉ = 20 rounds of commits. Each carries up to 5 elements (about 51 KB), so 8
    /// keeps a node's reveal traffic in flight around 400 KB. k reveal paths at once share the
    /// budget: about 3 + ⌈132k/8⌉ rounds.
    pub reveal_writes: usize,
}

impl Default for ChainLimits {
    /// 16 + 8 transactions in flight is far below what a validator's mempool accepts from one
    /// account (aptos-core's default `orderless_txn_capacity_per_user` is 5000), and bounds the
    /// commit polling of one node to 48 requests per second at the 500 ms poll interval.
    fn default() -> Self {
        ChainLimits { reads: 16, writes: 16, reveal_writes: 8 }
    }
}

/// [`PqChain`] with [`ChainLimits`] applied.
pub struct LimitedChain {
    inner: Arc<dyn PqChain>,
    reads: Semaphore,
    writes: Semaphore,
    reveal_writes: Semaphore,
}

impl LimitedChain {
    pub fn new(inner: Arc<dyn PqChain>, limits: ChainLimits) -> Self {
        LimitedChain {
            inner,
            reads: Semaphore::new(limits.reads.max(1)),
            writes: Semaphore::new(limits.writes.max(1)),
            reveal_writes: Semaphore::new(limits.reveal_writes.max(1)),
        }
    }
}

/// Run `call` once a slot of `slots` is free.
async fn limited<T>(slots: &Semaphore, call: impl Future<Output = Result<T>>) -> Result<T> {
    let _slot = slots.acquire().await.map_err(|_| anyhow!("chain request slots closed"))?;
    call.await
}

#[async_trait::async_trait]
impl PqChain for LimitedChain {
    fn me(&self) -> Addr {
        self.inner.me()
    }

    async fn now_micros(&self) -> Result<u64> {
        limited(&self.reads, self.inner.now_micros()).await
    }

    async fn auth_key(&self, account: &Addr) -> Result<[u8; 32]> {
        limited(&self.reads, self.inner.auth_key(account)).await
    }

    async fn endpoint(&self, worker: &Addr) -> Result<Option<String>> {
        limited(&self.reads, self.inner.endpoint(worker)).await
    }

    async fn share_keys(&self, worker: &Addr) -> Result<Vec<(Addr, pke_xwing::EncryptionKey)>> {
        limited(&self.reads, self.inner.share_keys(worker)).await
    }

    async fn share_key(&self, worker: &Addr, epoch_change: &Addr) -> Result<pke_xwing::EncryptionKey> {
        limited(&self.reads, self.inner.share_key(worker, epoch_change)).await
    }

    async fn register_share_key(&self, epoch_change: &Addr, ek: &pke_xwing::EncryptionKey) -> Result<()> {
        limited(&self.writes, self.inner.register_share_key(epoch_change, ek)).await
    }

    async fn session_kind(&self, addr: &Addr) -> Result<SessionKind> {
        limited(&self.reads, self.inner.session_kind(addr)).await
    }

    async fn epoch_change_subsessions(&self, epoch_change: &Addr) -> Result<(Vec<Addr>, Vec<Addr>)> {
        limited(&self.reads, self.inner.epoch_change_subsessions(epoch_change)).await
    }

    async fn attempt_erasable(&self, epoch_change: &Addr) -> Result<bool> {
        limited(&self.reads, self.inner.attempt_erasable(epoch_change)).await
    }

    async fn epoch_change_needs_key(&self, epoch_change: &Addr) -> Result<bool> {
        limited(&self.reads, self.inner.epoch_change_needs_key(epoch_change)).await
    }

    async fn pq_dkg(&self, addr: &Addr) -> Result<PqDkgSession> {
        limited(&self.reads, self.inner.pq_dkg(addr)).await
    }

    async fn pq_dkr(&self, addr: &Addr) -> Result<PqDkrSession> {
        limited(&self.reads, self.inner.pq_dkr(addr)).await
    }

    async fn pq_vss(&self, addr: &Addr) -> Result<PqVssSession> {
        limited(&self.reads, self.inner.pq_vss(addr)).await
    }

    async fn vss_num_z_uploaded(&self, vss: &Addr) -> Result<u64> {
        limited(&self.reads, self.inner.vss_num_z_uploaded(vss)).await
    }

    async fn vss_z(&self, vss: &Addr) -> Result<Vec<Vec<u64>>> {
        limited(&self.reads, self.inner.vss_z(vss)).await
    }

    async fn vss_reveal_progress(&self, vss: &Addr, position: u64) -> Result<u64> {
        limited(&self.reads, self.inner.vss_reveal_progress(vss, position)).await
    }

    async fn vss_revealed_opening(&self, vss: &Addr, position: u64) -> Result<Reveal> {
        limited(&self.reads, self.inner.vss_revealed_opening(vss, position)).await
    }

    async fn touch_pq_dkg(&self, dkg: &Addr) -> Result<()> {
        limited(&self.writes, self.inner.touch_pq_dkg(dkg)).await
    }

    async fn touch_pq_dkr(&self, dkr: &Addr) -> Result<()> {
        limited(&self.writes, self.inner.touch_pq_dkr(dkr)).await
    }

    async fn vss_commit(&self, vss: &Addr, commitments: &[[u8; 32]], ct_digests: &[[u8; 32]], z_hash: &[u8; 32]) -> Result<()> {
        limited(&self.writes, self.inner.vss_commit(vss, commitments, ct_digests, z_hash)).await
    }

    async fn vss_ack(&self, vss: &Addr, position: Option<u64>) -> Result<()> {
        limited(&self.writes, self.inner.vss_ack(vss, position)).await
    }

    async fn vss_upload_z(&self, vss: &Addr, element_start: u64, elements: &[Vec<u64>]) -> Result<()> {
        limited(&self.reveal_writes, self.inner.vss_upload_z(vss, element_start, elements)).await
    }

    async fn vss_reveal(&self, vss: &Addr, position: u64, element_start: u64, salt: &[u8], elements: &[Vec<u64>]) -> Result<()> {
        limited(&self.reveal_writes, self.inner.vss_reveal(vss, position, element_start, salt, elements)).await
    }

    async fn dkr_post_digest(&self, dkr: &Addr, digest: &[u8; 32]) -> Result<()> {
        limited(&self.writes, self.inner.dkr_post_digest(dkr, digest)).await
    }
}
