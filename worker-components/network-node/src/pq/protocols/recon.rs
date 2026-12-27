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
use super::super::runtime::{forbidden, gone, internal, not_ready, rejected, Connect, PullHandler, Runtime, ServeResult};
use super::super::shares::{decode_share_record, received_share, short, session_scratch, RECON_RESULT_ITEM};
use super::super::transport::Backoff;
use super::super::types::{addr_hex, parse_addr, Addr};
use super::super::wire::{self, AggregateMsg, MsgKind, PullRequest};
use super::common::{retry, until_shutdown};
use crate::wlog;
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
}

/// Run this node's part of the reconstruction until the value is public and this node has it (or
/// the session failed), then (in a process with a serve port) keep serving peers until
/// `shutdown_rx` fires. The handlers stay registered until [`release`] is called.
pub async fn run(cfg: RunConfig, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let rt = Runtime::shared(&cfg.connect).await?;
    rt.start_handling().await?;
    let id = parse_addr(&normalize_account_addr(&cfg.recon_session))?;
    let r = rt.chain().pq_recon(&id).await?;
    let pos = r.holders.iter().position(|h| *h == rt.me()).ok_or_else(|| anyhow!("this node is not a holder of the reconstruction"))?;
    let recon = Arc::new(Recon { rt: rt.clone(), id, pos, aggregate: Mutex::new(None), received: Mutex::new(HashMap::new()), backoff: Backoff::default() });
    rt.register(MsgKind::Aggregate, id, Arc::new(AggregateHandler(recon.clone())));
    rt.register(MsgKind::Result, id, Arc::new(ResultHandler(recon.clone())));
    let work = async {
        while retry("recon", &id, recon.advance().await).await {}
        Ok(())
    };
    until_shutdown(shutdown_rx, cfg.connect.serve_port.is_some(), work).await
}

/// Stop serving the reconstruction `id` and erase the value this node kept of it.
pub async fn release(rt: &Runtime, id: &Addr) {
    rt.unregister(MsgKind::Aggregate, id);
    rt.unregister(MsgKind::Result, id);
    let (ns, name) = session_scratch(id, RECON_RESULT_ITEM);
    if let Err(e) = rt.store().delete_scratch(&ns, &name).await {
        wlog!("pq: [recon {}] erase result: {:#}", short(id), e);
    }
}

/// The reconstructed value of `id`, once public and stored (checked against its hash on chain).
pub async fn stored_result(rt: &Runtime, id: &Addr, r: &PqReconSession) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let (ns, name) = session_scratch(id, RECON_RESULT_ITEM);
    let Some(b) = rt.store().get_scratch(&ns, &name).await? else { return Ok(None) };
    Ok(matches_hash(id, r, &b).then_some(b))
}

fn matches_hash(id: &Addr, r: &PqReconSession, body: &[u8]) -> bool {
    pilvi::OpenedValue::from_bytes(body).is_ok_and(|x| pilvi::opening_digest(id, &x)[..] == r.result_hash[..])
}

/// Pull the public value of the finished reconstruction `id` from its holders (`me`: this node's
/// position in whatever session asks, for the pull request) until one answers with a value whose
/// hash is the agreed one; store it. `true` once it is stored.
pub async fn fetch_result(rt: &Runtime, backoff: &Backoff, id: &Addr, r: &PqReconSession, me: u64) -> Result<bool> {
    if stored_result(rt, id, r).await?.is_some() {
        return Ok(true);
    }
    let (ns, name) = session_scratch(id, RECON_RESULT_ITEM);
    for (j, holder) in r.holders.iter().enumerate().filter(|(_, h)| **h != rt.me()) {
        let Ok(endpoint) = rt.endpoint_of(holder).await else { continue };
        let (ns, name) = (&ns, &name);
        let stored = rt
            .pull(backoff, holder, &endpoint, MsgKind::Result, id, j as u64, me, |body| async move {
                if !matches_hash(id, r, &body) {
                    bail!("the value does not have the hash the reconstruction agreed on");
                }
                rt.store().put_scratch(ns, name, &body).await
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
    rt: Arc<Runtime>,
    id: Addr,
    /// This node's index among the holders.
    pos: usize,
    aggregate: Mutex<Option<Arc<pilvi::Share>>>,
    /// The verified aggregate shares pulled from other holders, by holder index.
    received: Mutex<HashMap<usize, pilvi::Share>>,
    backoff: Backoff,
}

impl Recon {
    /// One step. `true`: nothing is left to do.
    async fn advance(&self) -> Result<bool> {
        self.rt.refresh_versions().await;
        let r = self.rt.chain().pq_recon(&self.id).await?;
        match r.state_code {
            RECON_STATE_FAIL => Ok(true),
            RECON_STATE_DONE => {
                *self.aggregate.lock().unwrap() = None;
                self.received.lock().unwrap().clear();
                fetch_result(&self.rt, &self.backoff, &self.id, &r, self.pos as u64).await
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
            Err(e) if ys.len() < n => {
                self.rt.warn_once(format!("recon-decode/{}/{}", hex::encode(self.id), ys.len()), || {
                    format!("pq: [recon {}] {} aggregate shares do not decode yet ({e}); waiting for more", short(&self.id), ys.len())
                });
                return Ok(());
            }
            Err(e) => bail!("aggregate shares from all {n} holders do not decode: {e}"),
        };
        if !dec.disagreeing.is_empty() {
            wlog!("pq: [recon {}] aggregate shares of holders {:?} disagree and were discarded", short(&self.id), dec.disagreeing);
        }
        let hash = pilvi::opening_digest(&self.id, &dec.x);
        let (ns, name) = session_scratch(&self.id, RECON_RESULT_ITEM);
        self.rt.store().put_scratch(&ns, &name, &dec.x.to_bytes()).await?;
        self.rt.chain().recon_vote(&self.id, &hash).await?;
        wlog!("pq: [recon {}] voted for the reconstructed value ({} aggregate shares)", short(&self.id), ys.len());
        Ok(())
    }

    async fn pull_aggregates(&self, r: &PqReconSession) {
        let missing: Vec<usize> = (0..r.holders.len()).filter(|j| !self.received.lock().unwrap().contains_key(j)).collect();
        let pulls = missing.into_iter().map(|j| async move {
            let Ok(endpoint) = self.rt.endpoint_of(&r.holders[j]).await else { return };
            self.rt
                .pull(&self.backoff, &r.holders[j], &endpoint, MsgKind::Aggregate, &self.id, j as u64, self.pos as u64, |body| async move {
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
        let auth = self.rt.chain().auth_key(&m.sender).await?;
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
        let (rt, f) = (&self.rt, r.fault_bound());
        let (mut parts, mut vss_total, mut vss_hidden) = (Vec::with_capacity(r.sources.len()), 0usize, 0usize);
        for src in &r.sources {
            let share = match rt.chain().session_kind(src).await? {
                SessionKind::PqVss => {
                    let v = rt.chain().pq_vss(src).await?;
                    vss_total += 1;
                    vss_hidden += usize::from(v.s.share_holder_acks.get(self.pos).copied().unwrap_or(false));
                    received_share(rt, &v, self.pos).await?
                }
                SessionKind::PqDkg => {
                    let g = rt.chain().pq_dkg(src).await?;
                    self.output_share(src, src, &g.epoch_change).await?
                }
                SessionKind::PqDkr => {
                    let d = rt.chain().pq_dkr(src).await?;
                    self.output_share(&d.original_session, src, &d.epoch_change).await?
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

    /// The share of keypair `keypair_id` stored under `ec`, if `producer` produced it.
    async fn output_share(&self, keypair_id: &Addr, producer: &Addr, ec: &Addr) -> Result<Option<pilvi::Share>> {
        let Some(raw) = self.rt.store().get_share(&addr_hex(keypair_id), ec).await? else { return Ok(None) };
        let (from, share) = decode_share_record(&raw)?;
        if from != *producer {
            bail!("stored share of {} was produced by {}, but the reconstruction lists {}", addr_hex(keypair_id), addr_hex(&from), addr_hex(producer));
        }
        Ok(Some(share))
    }
}

struct AggregateHandler(Arc<Recon>);
struct ResultHandler(Arc<Recon>);

#[async_trait::async_trait]
impl PullHandler for AggregateHandler {
    /// This node's aggregate share, signed, for another holder.
    async fn handle(&self, rt: &Runtime, req: &PullRequest) -> ServeResult {
        let recon = &self.0;
        let r = rt.chain().pq_recon(&req.session).await.map_err(|e| not_ready(format!("pq_recon session not readable: {e:#}")))?;
        let j = usize::try_from(req.requester_pos).map_err(rejected)?;
        if r.holders.get(j) != Some(&req.requester) {
            return Err(forbidden("the requester is not the holder at that index"));
        }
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
        let msg = AggregateMsg::signed(rt.sk(), recon.id, rt.me(), recon.pos as u64, pilvi::serialize_masked_opening(&y));
        Ok(wire::encode(&msg))
    }
}

#[async_trait::async_trait]
impl PullHandler for ResultHandler {
    /// The public reconstructed value, once the session agreed on it.
    async fn handle(&self, rt: &Runtime, req: &PullRequest) -> ServeResult {
        let r = rt.chain().pq_recon(&req.session).await.map_err(|e| not_ready(format!("pq_recon session not readable: {e:#}")))?;
        match r.state_code {
            RECON_STATE_DONE => {}
            RECON_STATE_FAIL => return Err(gone("reconstruction failed")),
            _ => return Err(not_ready("reconstruction not finished")),
        }
        match stored_result(rt, &self.0.id, &r).await.map_err(internal)? {
            Some(x) => Ok(x.to_vec()),
            None => Err(not_ready("this node does not have the value (yet)")),
        }
    }
}
