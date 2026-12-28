// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One holder of a reconstruction (`pq_recon`, protocols §6.4). The holders hold shares, at
//! aligned evaluation points, of the sharings listed in the session. Each adds up its shares into
//! its aggregate share, pulls the aggregate shares of the others, error-corrects them into the
//! value the sum shares, and votes for the hash of that value. Once a hash has f + 1 votes the
//! value is public: the holder keeps it and serves it to whoever asks (a holder that missed the
//! reconstruction fetches it the same way).
//!
//! A holder serves its aggregate share only if it holds a verified share (it was not publicly
//! revealed) in more than f of the listed `pq_vss` sessions: at most f of their dealers are
//! malicious, so one of those sessions has an honest dealer whose share of this holder stays
//! hidden, and the aggregate then hides everything the other sources share (protocols.md §6.4).
//!
//! [`RunConfig`] is the flat configuration of `network-node pq-recon`; a DKR's old holder starts
//! it when the dual dealing phase is over.

use super::super::chain::*;
use super::super::chain::AptosPqChain;
use super::super::pull::{self, Backoff};
use super::super::shares::{load_share, received_share, short, Tags, RECON_RESULT_ITEM};
use super::super::types::{addr_hex, parse_addr, Addr};
use super::super::wire::{self, AggregateMsg};
use super::common::{retry, until_shutdown, Connect};
use crate::maintainer_data_server::{self, gone, internal, not_ready, Handler, ServeResult};
use crate::wlog;
use ace_state_store::{PqState, Role};
use anyhow::{anyhow, bail, Result};
use rand::RngCore;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;
use vss_common::normalize_account_addr;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub connect: Connect,
    pub recon_session: String,
    /// What the maintainer erases the reconstructed value by: `tag` is the epoch change the
    /// reconstruction runs in. `old_tag` is the one the shares it reads were dealt in (a revealed
    /// share the holder recovers is kept under it, like the holder protocol does).
    pub tag: Option<String>,
    pub old_tag: Option<String>,
}

/// Run this node's part of the reconstruction until the value is public and this node has it (or
/// the session failed). It serves its aggregate share and the value at its peer endpoint while it
/// runs; a parent that still needs the value served afterwards calls [`keep_serving_result`].
pub async fn run(cfg: RunConfig, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let (chain, store) = (cfg.connect.chain()?, cfg.connect.store().await?);
    let port = cfg.connect.peer_port()?;
    let id = parse_addr(&normalize_account_addr(&cfg.recon_session))?;
    let r = chain.pq_recon(&id).await?;
    let pos = r.holders.iter().position(|h| *h == chain.me()).ok_or_else(|| anyhow!("this node is not a holder of the reconstruction"))?;
    let tags = Tags { new: cfg.tag.clone(), old: cfg.old_tag.clone() };
    let recon = Arc::new(Recon { chain, store, id, pos, tags, port, aggregate: Mutex::new(None), received: Mutex::new(HashMap::new()), backoff: Backoff::default() });
    let work = async {
        while retry("recon", &id, recon.advance().await).await {}
        Ok(())
    };
    until_shutdown(shutdown_rx, work).await
}

/// Serve the value of the reconstruction `id` for another TTL. The reconstruction's own loop does
/// so while it runs; whoever still needs the value served afterwards (a DKR's old holder, until
/// the new holders have it) calls this each iteration.
pub async fn keep_serving_result(connect: &Connect, id: &Addr) {
    let served = async {
        let handler = ResultHandler { chain: connect.chain()?, store: connect.store().await?, id: *id };
        maintainer_data_server::serve(connect.peer_port()?, &wire::result_path(id), Arc::new(handler)).await
    };
    if let Err(e) = served.await {
        wlog!("pq: [recon {}] serve the value: {e:#}", short(id));
    }
}

/// The reconstructed value of `id`, once public and stored (checked against its hash on chain).
pub async fn stored_result(store: &PqState, id: &Addr, r: &PqReconSession) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(b) = store.get_item(Role::ReconPlayers, id, RECON_RESULT_ITEM).await? else { return Ok(None) };
    Ok(matches_hash(id, r, &b).then_some(b))
}

fn matches_hash(id: &Addr, r: &PqReconSession, body: &[u8]) -> bool {
    pilvi::OpenedValue::from_bytes(body).is_ok_and(|x| pilvi::opening_digest(id, &x)[..] == r.result_hash[..])
}

/// Pull the public value of the finished reconstruction `id` from its holders until one answers
/// with a value whose hash is the agreed one; store it. `true` once it is stored.
pub async fn fetch_result(
    chain: &AptosPqChain,
    store: &PqState,
    tag: Option<&str>,
    backoff: &Backoff,
    id: &Addr,
    r: &PqReconSession,
) -> Result<bool> {
    if stored_result(store, id, r).await?.is_some() {
        return Ok(true);
    }
    for holder in r.holders.iter().filter(|h| **h != chain.me()) {
        let Ok(endpoint) = chain.peer_endpoint_of(holder).await else { continue };
        let stored = pull::pull(backoff, &endpoint, &wire::result_path(id), |body| async move {
            if !matches_hash(id, r, &body) {
                bail!("the value does not have the hash the reconstruction agreed on");
            }
            store.put_item(Role::ReconPlayers, id, tag, RECON_RESULT_ITEM, &body).await
        })
        .await;
        if stored {
            return Ok(true);
        }
    }
    Ok(false)
}

enum Aggregate {
    Ready(Arc<pilvi::Share>),
    /// A share this node holds of a source is not there (yet).
    Missing,
    /// Fewer than f + 1 of the listed VSS sessions left this node's share hidden.
    Withheld,
}

struct Recon {
    chain: Arc<AptosPqChain>,
    store: Arc<PqState>,
    id: Addr,
    /// This node's index among the holders.
    pos: usize,
    tags: Tags,
    /// The port of the maintainer data server.
    port: u16,
    aggregate: Mutex<Option<Arc<pilvi::Share>>>,
    /// The verified aggregate shares pulled from other holders, by holder index.
    received: Mutex<HashMap<usize, pilvi::Share>>,
    backoff: Backoff,
}

impl Recon {
    /// Serve (again) this node's aggregate share and the value.
    async fn serve(self: &Arc<Self>) -> Result<()> {
        let result = ResultHandler { chain: self.chain.clone(), store: self.store.clone(), id: self.id };
        maintainer_data_server::serve(self.port, &wire::aggregate_path(&self.id), Arc::new(AggregateHandler(self.clone()))).await?;
        maintainer_data_server::serve(self.port, &wire::result_path(&self.id), Arc::new(result)).await
    }

    /// One step. `true`: nothing is left to do.
    async fn advance(self: &Arc<Self>) -> Result<bool> {
        self.chain.refresh_versions().await;
        self.serve().await?;
        let r = self.chain.pq_recon(&self.id).await?;
        match r.state_code {
            RECON_STATE_FAIL => Ok(true),
            RECON_STATE_DONE => {
                *self.aggregate.lock().unwrap() = None;
                self.received.lock().unwrap().clear();
                fetch_result(&self.chain, &self.store, self.tags.new.as_deref(), &self.backoff, &self.id, &r).await
            }
            _ => {
                self.reconstruct(&r).await?;
                Ok(false)
            }
        }
    }

    /// Collect aggregate shares; with enough of them, decode, keep the value and vote.
    async fn reconstruct(&self, r: &PqReconSession) -> Result<()> {
        if !r.votes[self.pos].is_empty() {
            return Ok(());
        }
        if let Aggregate::Ready(own) = self.aggregate(r).await? {
            self.received.lock().unwrap().insert(self.pos, (*own).clone());
        }
        self.pull_aggregates(r).await;
        let (f, n) = (r.fault_bound(), r.holders.len());
        let ys: Vec<pilvi::Share> = self.received.lock().unwrap().values().cloned().collect();
        if ys.len() < 2 * f + 1 {
            return Ok(());
        }
        let mut pi_seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(pi_seed.as_mut());
        let dec = match pilvi::decode_masked_openings(&ys, n, f + 1, f, &pi_seed) {
            Ok(d) => d,
            Err(_) if ys.len() < n => return Ok(()),
            Err(e) => bail!("aggregate shares from all {n} holders do not decode: {e}"),
        };
        if !dec.disagreeing.is_empty() {
            wlog!("pq: [recon {}] aggregate shares of holders {:?} disagree and were discarded", short(&self.id), dec.disagreeing);
        }
        let hash = pilvi::opening_digest(&self.id, &dec.x);
        self.store.put_item(Role::ReconPlayers, &self.id, self.tags.new.as_deref(), RECON_RESULT_ITEM, &dec.x.to_bytes()).await?;
        self.chain.recon_vote(&self.id, &hash).await?;
        wlog!("pq: [recon {}] voted for the reconstructed value ({} aggregate shares)", short(&self.id), ys.len());
        Ok(())
    }

    async fn pull_aggregates(&self, r: &PqReconSession) {
        let missing: Vec<usize> = (0..r.holders.len()).filter(|j| !self.received.lock().unwrap().contains_key(j)).collect();
        let pulls = missing.into_iter().map(|j| async move {
            let Ok(endpoint) = self.chain.peer_endpoint_of(&r.holders[j]).await else { return };
            pull::pull(&self.backoff, &endpoint, &wire::aggregate_path(&self.id), |body| async move {
                let y = self.verify_aggregate(r, j, &body).await?;
                self.received.lock().unwrap().insert(j, y);
                Ok(())
            })
            .await;
        });
        futures::future::join_all(pulls).await;
    }

    /// Check a pulled aggregate share from holder `j`: signature against the sender's on-chain
    /// key, position, and the share's own index.
    async fn verify_aggregate(&self, r: &PqReconSession, j: usize, body: &[u8]) -> Result<pilvi::Share> {
        let m = wire::decode_aggregate(body)?;
        if m.recon_session != self.id || m.sender_pos != j as u64 || r.holders.get(j) != Some(&m.sender) {
            bail!("aggregate share is for another session or holder");
        }
        let auth = self.chain.auth_key(&m.sender).await?;
        m.verify_signature(&auth)?;
        let y = pilvi::deserialize_masked_opening(&m.share).map_err(|e| anyhow!("aggregate share: pilvi: {e}"))?;
        if y.index() as usize != j {
            bail!("aggregate share index does not match sender_pos");
        }
        Ok(y)
    }

    /// The sum of this node's shares of every source, cached.
    async fn aggregate(&self, r: &PqReconSession) -> Result<Aggregate> {
        if let Some(a) = self.aggregate.lock().unwrap().as_ref() {
            return Ok(Aggregate::Ready(a.clone()));
        }
        let (chain, f) = (&self.chain, r.fault_bound());
        let (mut parts, mut vss_total, mut vss_hidden) = (Vec::with_capacity(r.sources.len()), 0usize, 0usize);
        for src in &r.sources {
            let share = match chain.session_kind(src).await? {
                SessionKind::PqVss => {
                    let v = chain.pq_vss(src).await?;
                    vss_total += 1;
                    vss_hidden += usize::from(v.s.share_holder_acks.get(self.pos).copied().unwrap_or(false));
                    received_share(chain, &self.store, &self.tags, &v, self.pos).await?
                }
                SessionKind::PqDkg => {
                    self.output_share(src).await?
                }
                SessionKind::PqDkr => {
                    self.output_share(src).await?
                }
                SessionKind::Other => bail!("source {} is not a sharing session", addr_hex(src)),
            };
            let Some(share) = share else { return Ok(Aggregate::Missing) };
            parts.push(share);
        }
        if vss_total > 0 && vss_hidden <= f {
            return Ok(Aggregate::Withheld);
        }
        let sum = Arc::new(pilvi::aggregate(&parts).map_err(|e| anyhow!("pilvi aggregate: {e}"))?);
        if sum.index() as usize != self.pos {
            bail!("aggregate share has index {} but this node is holder {}", sum.index(), self.pos);
        }
        *self.aggregate.lock().unwrap() = Some(sum.clone());
        Ok(Aggregate::Ready(sum))
    }

    /// The output share `producer` (a DKG or DKR the reconstruction lists) gave this node.
    async fn output_share(&self, producer: &Addr) -> Result<Option<pilvi::Share>> {
        let Some(record) = load_share(&self.store, producer).await? else { return Ok(None) };
        if record.session != *producer {
            bail!("the share kept for {} was produced by {}", addr_hex(producer), addr_hex(&record.session));
        }
        Ok(Some(record.share))
    }
}

/// This node's aggregate share, for another holder.
struct AggregateHandler(Arc<Recon>);

/// The public reconstructed value.
struct ResultHandler {
    chain: Arc<AptosPqChain>,
    store: Arc<PqState>,
    id: Addr,
}

#[async_trait::async_trait]
impl Handler for AggregateHandler {
    /// This node's aggregate share, signed, for another holder.
    async fn handle(&self) -> ServeResult {
        let recon = &self.0;
        let r = recon.chain.pq_recon(&recon.id).await.map_err(|e| not_ready(format!("pq_recon session not readable: {e:#}")))?;
        if r.state_code != RECON_STATE_ACTIVE {
            return Err(gone("reconstruction over"));
        }
        let y = match recon.aggregate(&r).await.map_err(internal)? {
            Aggregate::Ready(y) => y,
            Aggregate::Missing => return Err(not_ready("a share of a source is still missing")),
            Aggregate::Withheld => {
                return Err(gone("aggregate share withheld: too few of the listed VSS sessions left this node's share hidden"))
            }
        };
        let msg = AggregateMsg::signed(recon.chain.sk(), recon.id, recon.chain.me(), recon.pos as u64, pilvi::serialize_masked_opening(&y));
        Ok(wire::encode(&msg))
    }
}

#[async_trait::async_trait]
impl Handler for ResultHandler {
    /// The public reconstructed value, once the session agreed on it.
    async fn handle(&self) -> ServeResult {
        let r = self.chain.pq_recon(&self.id).await.map_err(|e| not_ready(format!("pq_recon session not readable: {e:#}")))?;
        match r.state_code {
            RECON_STATE_DONE => {}
            RECON_STATE_FAIL => return Err(gone("reconstruction failed")),
            _ => return Err(not_ready("reconstruction not finished")),
        }
        match stored_result(&self.store, &self.id, &r).await.map_err(internal)? {
            Some(x) => Ok(x.to_vec()),
            None => Err(not_ready("this node does not have the value (yet)")),
        }
    }
}
