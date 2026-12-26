// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The VSS recipient client (protocols §6.1, §6.6). It needs a `pq_vss` session, an account and
//! the decryption key the session lists for it; everything else it reads from the session:
//! which positions the node holds, the dealer and its endpoint, the commitments. For each
//! position it pulls the position's ciphertext from the dealer once the commitment is on chain,
//! decrypts it, verifies it against the commitments, stores the share, and only then ACKs.
//!
//! [`run`] is the standalone form, with the flat configuration of `network-node pq-vss-recipient`.
//! A process that runs many recipients (the DKG and DKR clients) builds a [`Recipient`] from its
//! own handles instead, so that they share one chain connection, one state store and one set of
//! limits.

use super::chain::{AptosPqChain, PqChain, PqVssSession, VSS_STATE_DEALER_COMMIT, VSS_STATE_RECIPIENT_ACK, VSS_STATE_SUCCESS};
use super::keys;
use super::transport::{Backoff, FetchError, HttpTransport, PqServe, PqTransport, RetryPolicy, ServeError};
use super::types::{addr_hex, parse_addr, Addr, Segment, VssLayout};
use super::vss::{CommitView, PilviVss, VssBackend, VssParams};
use super::wire::{self, MsgKind, SignedPullRequest};
use crate::wlog;
use ace_state_store::PqState;
use anyhow::{anyhow, bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use vss_common::{normalize_account_addr, parse_ed25519_signing_key_hex, pke, pke_xwing, AptosRpc};

const POLL: Duration = Duration::from_secs(2);

/// What `network-node pq-vss-recipient` takes. The same as `vss-recipient run` of the v5 stack,
/// except that the shares are not on chain: the recipient keeps what it receives in a state store.
#[derive(Debug, Clone)]
pub struct RunConfig {
    pub rpc_url: String,
    pub rpc_api_key: Option<String>,
    pub rpc_gas_key: Option<String>,
    /// The address the ACE packages are published at.
    pub ace_contract: String,
    pub vss_session: String,
    pub account_addr: String,
    pub account_sk_hex: String,
    /// The wire form of the decryption key (`pke.DecryptionKey.toBytes()`, X-Wing), hex.
    pub pke_dk_hex: String,
    /// `file://…`, `sqlite://…`, … ([`ace_state_store`]).
    pub state_store: String,
}

/// Run the recipient of `cfg.vss_session` until every position this account holds is ACKed (or
/// the session is over), or until `shutdown_rx` fires.
pub async fn run(cfg: RunConfig, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let rpc = AptosRpc::new_with_gas_key(cfg.rpc_url.clone(), cfg.rpc_api_key.clone(), cfg.rpc_gas_key.clone());
    let sk = parse_ed25519_signing_key_hex(&cfg.account_sk_hex)?;
    let ace = parse_addr(&normalize_account_addr(&cfg.ace_contract))?;
    let chain = Arc::new(AptosPqChain::new(rpc, &normalize_account_addr(&cfg.account_addr), sk.clone())?.pinned_to(ace));
    let store = crate::state_store::open_state_store(Some(&cfg.state_store))
        .await?
        .ok_or_else(|| anyhow!("--state-store is required"))?;
    let dk = keys::xwing_dk_from_wire_hex(&cfg.pke_dk_hex)?;
    let recipient = Recipient::new(chain, store, sk, dk, Arc::new(HttpTransport::new()));
    let session = parse_addr(&normalize_account_addr(&cfg.vss_session))?;
    wlog!("vss-recipient: starting (account={} session={})", cfg.account_addr, addr_hex(&session));
    tokio::select! {
        r = recipient.run(session) => r,
        _ = shutdown_rx => Ok(()),
    }
}

/// Which of the node's positions in a session a recipient serves. A node in both committees of a
/// dual session holds one position per segment, and the two committees' clients are separate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Positions {
    All,
    Segment(Segment),
}

/// Where the verified share of position `p` of a session is kept: `(bucket, name)` of the state
/// store's scratch space; `None` for a position without a key (nothing is stored).
pub type ShareSlot = Arc<dyn Fn(&PqVssSession, usize) -> Result<Option<(Addr, String)>> + Send + Sync>;

/// At most `per_peer` pulls in flight to any one peer, however many recipients there are.
pub struct PullSlots {
    per_peer: usize,
    peers: Mutex<HashMap<Addr, Arc<Semaphore>>>,
}

impl PullSlots {
    pub fn new(per_peer: usize) -> Self {
        PullSlots { per_peer: per_peer.max(1), peers: Mutex::new(HashMap::new()) }
    }

    pub async fn acquire(&self, peer: &Addr) -> Result<OwnedSemaphorePermit> {
        let s = self.peers.lock().unwrap().entry(*peer).or_insert_with(|| Arc::new(Semaphore::new(self.per_peer))).clone();
        s.acquire_owned().await.map_err(|e| anyhow!("{e}"))
    }
}

/// `vss/<session>/<position>`: the scratch name of a verified share of a VSS session.
pub fn vss_name(vss: &Addr, position: usize) -> String {
    format!("vss/{}/{}", hex::encode(vss), position)
}

pub struct Recipient {
    pub(crate) chain: Arc<dyn PqChain>,
    pub(crate) store: Arc<PqState>,
    /// Signs the pull requests.
    pub(crate) sk: ed25519_dalek::SigningKey,
    /// The decryption key of the key the session lists for this node.
    pub(crate) dk: pke_xwing::DecryptionKey,
    pub(crate) transport: Arc<dyn PqTransport>,
    /// Answers a request addressed to this very node (the dealer is this node) without leaving
    /// the process, if the process serves pulls.
    pub(crate) local: Option<Arc<dyn PqServe>>,
    pub(crate) slots: Arc<PullSlots>,
    pub(crate) retry: RetryPolicy,
    pub(crate) slot: ShareSlot,
    /// The recipient stops as soon as this is false (its parent no longer wants the session).
    pub(crate) wanted: Arc<dyn Fn() -> bool + Send + Sync>,
    pub(crate) positions: Positions,
    backoff: Backoff,
    warned: Mutex<HashSet<String>>,
    #[cfg(test)]
    pub(crate) withhold_acks_from_others: bool,
}

impl Recipient {
    /// A recipient that keeps what it receives under the session itself.
    pub fn new(
        chain: Arc<dyn PqChain>,
        store: Arc<PqState>,
        sk: ed25519_dalek::SigningKey,
        dk: pke_xwing::DecryptionKey,
        transport: Arc<dyn PqTransport>,
    ) -> Self {
        Recipient {
            chain,
            store,
            sk,
            dk,
            transport,
            local: None,
            slots: Arc::new(PullSlots::new(1)),
            retry: RetryPolicy::default(),
            slot: Arc::new(|v, p| Ok(Some((v.addr, vss_name(&v.addr, p))))),
            wanted: Arc::new(|| true),
            positions: Positions::All,
            backoff: Backoff::default(),
            warned: Mutex::new(HashSet::new()),
            #[cfg(test)]
            withhold_acks_from_others: false,
        }
    }

    /// Poll `session` until this node's positions are done.
    pub async fn run(&self, session: Addr) -> Result<()> {
        while (self.wanted)() {
            match self.advance(&session).await {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => wlog!("pq: [vss recipient {}] {:#}", hex::encode(&session[..4]), e),
            }
            tokio::time::sleep(POLL).await;
        }
        Ok(())
    }

    /// One step. `true`: nothing is left to do.
    pub async fn advance(&self, session: &Addr) -> Result<bool> {
        let v = self.chain.pq_vss(session).await?;
        if !(self.wanted)() {
            return Ok(true);
        }
        let mine = self.my_positions(&v);
        if mine.is_empty() {
            bail!("this node holds no position of the VSS session");
        }
        #[cfg(test)]
        if self.withhold_acks_from_others && v.s.dealer != self.chain.me() {
            return Ok(true);
        }
        if v.is_terminal() {
            return self.finish(&v, &mine).await;
        }
        match v.s.state_code {
            VSS_STATE_DEALER_COMMIT => Ok(false),
            VSS_STATE_RECIPIENT_ACK => {
                let mut done = true;
                for &p in &mine {
                    done &= self.ack_position(&v, p).await?;
                }
                Ok(done)
            }
            _ => Ok(true),
        }
    }

    fn my_positions(&self, v: &PqVssSession) -> Vec<usize> {
        let in_scope = |p: usize| match self.positions {
            Positions::All => true,
            Positions::Segment(s) => v.layout.locate(p).is_some_and(|(seg, _)| seg == s),
        };
        v.positions_of(&self.chain.me()).into_iter().filter(|&p| in_scope(p)).collect()
    }

    /// The session is over. If the dealer revealed one of our positions publicly, keep the share
    /// that opening gives.
    async fn finish(&self, v: &PqVssSession, mine: &[usize]) -> Result<bool> {
        if v.s.state_code != VSS_STATE_SUCCESS {
            return Ok(true);
        }
        for &p in mine {
            if !v.s.reveal_verified.get(p).copied().unwrap_or(false) {
                continue;
            }
            let Some((bucket, name)) = (self.slot)(v, p)? else { continue };
            if self.store.get_scratch(&bucket, &name).await?.is_some() {
                continue;
            }
            let share = revealed_share(self.chain.as_ref(), v, p).await?;
            self.store.put_scratch(&bucket, &name, &pilvi::serialize_share(&share)).await?;
            self.warn_once(format!("revealed/{}/{p}", hex::encode(v.addr)), || {
                format!("pq: [vss {}] position {p} recovered from the public reveal", hex::encode(&v.addr[..4]))
            });
        }
        Ok(true)
    }

    /// Position `p`: pull its ciphertext from the dealer unless the share is stored, verify,
    /// store, ACK. `true` once nothing is left to do for it.
    async fn ack_position(&self, v: &PqVssSession, p: usize) -> Result<bool> {
        if v.s.share_holder_acks[p] {
            return Ok(true);
        }
        // A real read, not the manifest: an ACK must mean "stored". A position without a key
        // gets no ciphertext and never ACKs.
        let Some((bucket, name)) = (self.slot)(v, p)? else { return Ok(true) };
        let stored = self.store.get_scratch(&bucket, &name).await?.is_some() || self.pull_dealing(v, p, &bucket, &name).await?;
        if !stored {
            return Ok(false);
        }
        let position = match v.layout {
            VssLayout::Single { .. } => None,
            VssLayout::Dual { .. } => Some(p as u64),
        };
        self.chain.vss_ack(&v.addr, position).await.context("ACK")?;
        Ok(true)
    }

    /// One pull of position `p`'s ciphertext unless it is backing off; `true` = stored now.
    async fn pull_dealing(&self, v: &PqVssSession, p: usize, bucket: &Addr, name: &str) -> Result<bool> {
        if !self.backoff.due(MsgKind::Dealing, &v.addr, p as u64) {
            return Ok(false);
        }
        let endpoint = v.endpoint_of(&v.s.dealer)?;
        let r = match self.fetch(v, p, &endpoint).await {
            Ok(body) => self.accept(v, p, bucket, name, &body).await.map_err(|e| FetchError::Retry(format!("{e:#}"))),
            Err(e) => Err(e),
        };
        let (session, slot) = (&v.addr, p as u64);
        match r {
            Ok(()) => {
                self.backoff.record(MsgKind::Dealing, session, slot, true, &self.retry);
                Ok(true)
            }
            Err(FetchError::Gone(m)) => {
                self.backoff.give_up(MsgKind::Dealing, session, slot);
                wlog!("pq: [pull {}] dealing {p}: {m} (not asking again)", hex::encode(&session[..4]));
                Ok(false)
            }
            Err(FetchError::Retry(m)) => {
                self.backoff.record(MsgKind::Dealing, session, slot, false, &self.retry);
                self.warn_once(format!("pull/{}/{p}", hex::encode(session)), || {
                    format!("pq: [pull {}] dealing {p}: {m} (retrying with backoff)", hex::encode(&session[..4]))
                });
                Ok(false)
            }
        }
    }

    async fn fetch(&self, v: &PqVssSession, p: usize, endpoint: &str) -> Result<Vec<u8>, FetchError> {
        let (me, from) = (self.chain.me(), v.s.dealer);
        let req = wire::encode(&SignedPullRequest::signed(&self.sk, MsgKind::Dealing, v.addr, me, p as u64, from));
        if from == me {
            if let Some(local) = &self.local {
                return local.serve(&req).await.map_err(ServeError::into_fetch_error);
            }
        }
        let _slot = self.slots.acquire(&from).await.map_err(|e| FetchError::Retry(e.to_string()))?;
        self.transport.fetch(&from, endpoint, req).await
    }

    async fn accept(&self, v: &PqVssSession, p: usize, bucket: &Addr, name: &str, body: &[u8]) -> Result<()> {
        let share = self.verify_dealing(v, p, body)?;
        self.store.put_scratch(bucket, name, &pilvi::serialize_share(&share)).await
    }

    /// Check a pulled dealing for position `p` of `v` and decrypt and verify it: digest against
    /// the chain, X-Wing under the key the session lists, Π_LA against the commitments and
    /// `z_hash`.
    pub(crate) fn verify_dealing(&self, v: &PqVssSession, p: usize, body: &[u8]) -> Result<pilvi::Share> {
        let m = wire::decode_dealing(body)?;
        if m.vss_session != v.addr || m.position != p as u64 {
            bail!("dealing is for another session or position");
        }
        let info = v.s.holder_infos.get(p).ok_or_else(|| anyhow!("position {p} out of range"))?;
        let Some(info) = info else { bail!("this position has no key and receives no dealing") };
        if v.s.ct_digests.get(p).map(|d| d.as_slice()) != Some(&wire::sha3(&m.ct)[..]) {
            bail!("ciphertext digest does not match the on-chain ct_digest");
        }
        let ct = match bcs::from_bytes::<pke::Ciphertext>(&m.ct) {
            Ok(pke::Ciphertext::XWing(c)) => c,
            _ => bail!("not a BCS X-Wing ciphertext"),
        };
        keys::check_listed_key(&self.dk, info)?;
        let pt = zeroize::Zeroizing::new(
            pke_xwing::decrypt(&self.dk, &ct, &keys::dealing_ad(&v.addr, m.position)).map_err(|e| anyhow!("decryption: {e:#}"))?,
        );
        let commitments = v.commitments32()?;
        let z_hash = v.z_hash32()?;
        let view = CommitView { commitments: &commitments, z_hash: &z_hash };
        PilviVss
            .verify(&VssParams { session: v.addr, layout: v.layout }, p, &pt, &view)
            .map_err(|e| anyhow!("VSS verification failed: {e:#}"))
    }

    fn warn_once(&self, key: String, msg: impl FnOnce() -> String) {
        if self.warned.lock().unwrap().insert(key) {
            wlog!("{}", msg());
        }
    }
}

/// The share of position `p` of `v` that the dealer's public reveal gives (a revealed opening is
/// public, so any node can compute it).
pub async fn revealed_share(chain: &dyn PqChain, v: &PqVssSession, p: usize) -> Result<pilvi::Share> {
    let reveal = chain.vss_revealed_opening(&v.addr, p as u64).await?;
    let z = chain.vss_z(&v.addr).await?;
    let commitments = v.commitments32()?;
    let z_hash = v.z_hash32()?;
    let view = CommitView { commitments: &commitments, z_hash: &z_hash };
    PilviVss.share_from_reveal(&VssParams { session: v.addr, layout: v.layout }, p, &reveal, &z, &view)
}

