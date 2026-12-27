// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The VSS dealer: commit the dealing, serve the ciphertexts to the recipients that pull them,
//! take the public reveal path for recipients that do not ACK.
//!
//! [`RunConfig`] is the flat configuration of `network-node pq-vss-dealer`. A DKG or DKR starts
//! the dealer of its own position's VSS session the same way, with `scope` filled in.
//!
//! **Dealing seeds.** A dealing's randomness derives from a seed of the session's scope
//! ([`SeedSource`]). Dealt by itself (the session is its own attempt), or in a DKG: the epoch
//! seed of the attempt (this attempt's key, even if the node registered too late to be in the key
//! set). In a DKR: the attempt's `dkr_seed`, stored under the old epoch change, so that the dual
//! polynomials `a_j`, `b_j` become unrecoverable no later than the old share (protocols.md §6.5).
//! Dealings are deterministic in the seed, so a restarted dealer regenerates the committed
//! dealing byte for byte.

use super::super::chain::*;
use super::super::keys;
use super::super::runtime::{forbidden, gone, internal, not_ready, rejected, Connect, PullHandler, Runtime, ServeResult};
use super::super::shares::{short, Scope};
use super::super::types::{addr_hex, parse_addr, Addr};
use super::super::vss::{Dealing, PilviVss, VssParams};
use super::super::wire::{self, DealingMsg, MsgKind, PullRequest, WIRE_VERSION};
use super::common::{retry, until_shutdown};
use crate::wlog;
use anyhow::{anyhow, bail, Context, Result};
use futures::future::join_all;
use std::sync::{Arc, Mutex};
use tokio::sync::{oneshot, OnceCell};
use vss_common::{normalize_account_addr, pke, pke_xwing};
use zeroize::Zeroizing;

/// Extra time after `pq_vss`'s ACK window before a dealer takes the public reveal path for
/// recipients that did not ACK (each revealed opening becomes public, so give slow recipients a
/// chance first).
const REVEAL_GRACE_MICROS: u64 = 20_000_000;

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub connect: Connect,
    pub vss_session: String,
    /// Port this process serves peer pulls on; the session must list an endpoint that reaches
    /// it. `None`: the process serves pulls already (the maintainer, or a parent protocol that
    /// opened the port).
    pub serve_port: Option<u16>,
    /// Where the session's material and dealing seed live. Set by a parent protocol; `None`: the
    /// session is its own attempt.
    pub scope: Option<Scope>,
}

/// Run the dealer of `cfg.vss_session` until the session is over, then (with a `serve_port`) keep
/// serving peers until `shutdown_rx` fires.
pub async fn run(cfg: RunConfig, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let rt = Runtime::shared(&cfg.connect).await?;
    if let Some(port) = cfg.serve_port {
        rt.serve_on(port).await?;
    }
    let session = parse_addr(&normalize_account_addr(&cfg.vss_session))?;
    let scope = cfg.scope.unwrap_or_else(|| Scope::standalone(&session));
    if cfg.scope.is_none() {
        // The session is its own attempt: that is where the node keeps what it deals from.
        keys::ensure_epoch_seed(rt.store(), &session).await?;
    }
    if rt.chain().pq_vss(&session).await?.s.dealer != rt.me() {
        bail!("this node is not the dealer of the VSS session");
    }
    let dealer = Arc::new(Dealer { rt: rt.clone(), session, scope, cell: Mutex::new(Arc::default()) });
    rt.register(MsgKind::Dealing, session, scope, dealer.clone());
    wlog!("pq: [vss {}] dealing as {}", short(&session), addr_hex(&rt.me()));
    until_shutdown(shutdown_rx, cfg.serve_port.is_some(), dealer.work()).await
}

/// Where a dealer's dealing seed comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeedSource {
    /// The epoch seed stored under the attempt.
    Epoch(Addr),
    /// The attempt's `dkr_seed`, stored under the old epoch change.
    Dkr { old: Addr, attempt: Addr },
}

impl SeedSource {
    fn of(scope: &Scope) -> SeedSource {
        match scope.old_ns {
            None => SeedSource::Epoch(scope.ns),
            Some(old) => SeedSource::Dkr { old, attempt: scope.ns },
        }
    }
}

struct CachedDealing {
    dealing: Dealing,
    /// BCS(`pke::Ciphertext`) per global position.
    cts: Vec<Vec<u8>>,
    digests: Vec<[u8; 32]>,
}

struct Dealer {
    rt: Arc<Runtime>,
    session: Addr,
    scope: Scope,
    /// The regenerated dealing, computed once however many callers (dealer work, concurrent
    /// serves) ask for it at the same time. A cache only.
    cell: Mutex<Arc<OnceCell<Arc<CachedDealing>>>>,
}

impl Dealer {
    async fn work(&self) -> Result<()> {
        while !self.rt.is_erased(&self.scope.ns) && retry("vss dealer", &self.session, self.advance().await).await {}
        Ok(())
    }

    async fn advance(&self) -> Result<bool> {
        let v = self.rt.chain().pq_vss(&self.session).await?;
        if v.is_terminal() {
            *self.cell.lock().unwrap() = Arc::default();
            return Ok(true);
        }
        if v.s.dealer != self.rt.me() {
            bail!("unexpected dealer for VSS session");
        }
        self.deal_or_reveal(&v).await?;
        Ok(false)
    }

    async fn deal_or_reveal(&self, v: &PqVssSession) -> Result<()> {
        match v.s.state_code {
            VSS_STATE_DEALER_COMMIT => {
                let d = self.dealing(v, true).await?;
                self.rt.chain().vss_commit(&v.addr, &d.dealing.commitments, &d.digests, &d.dealing.z_hash).await?;
                wlog!("pq: [vss {}] committed dealing ({} positions, backend {})", short(&v.addr), d.digests.len(), PilviVss.name());
            }
            VSS_STATE_RECIPIENT_ACK => {
                let d = self.dealing(v, false).await?;
                if v.commitments32()? != d.dealing.commitments {
                    bail!("on-chain commitments differ from the regenerated dealing (seed lost or replaced?)");
                }
                // Recipients pull their ciphertexts (serve_dealing); nothing to send.
                let acks = &v.s.share_holder_acks;
                if acks.iter().any(|a| !a) && v.layout.reveal_allowed(acks) {
                    let now = self.rt.chain().now_micros().await?;
                    let due = v.s.deal_time_micros.saturating_add(ACK_WINDOW_MICROS).saturating_add(REVEAL_GRACE_MICROS);
                    if now > due {
                        self.reveal_path(v, &d).await?;
                    }
                }
            }
            VSS_STATE_DEALER_REVEAL => {
                let d = self.dealing(v, false).await?;
                self.reveal_path(v, &d).await?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Complaint path: upload z, then reveal every non-ACKer's opening; resumes from the on-chain
    /// progress. `pq_vss` takes z and each opening in chunks, in order (`element_start` must be
    /// what is already there), and an opening only after all of z, so z goes chunk by chunk and
    /// then the openings in parallel, each one chunk by chunk.
    async fn reveal_path(&self, v: &PqVssSession, d: &CachedDealing) -> Result<()> {
        self.upload_z(v, d).await?;
        let todo: Vec<usize> = (0..v.s.share_holder_acks.len())
            .filter(|&p| !v.s.share_holder_acks[p] && !v.s.reveal_verified[p])
            .collect();
        let results = join_all(todo.iter().map(|&p| self.reveal_opening(v, d, p))).await;
        let mut failed = Vec::new();
        for (p, r) in todo.iter().zip(results) {
            if let Err(e) = r {
                wlog!("pq: [vss {}] reveal position {}: {:#}", short(&v.addr), p, e);
                failed.push(*p);
            }
        }
        if !failed.is_empty() {
            bail!("positions {failed:?} not revealed yet");
        }
        Ok(())
    }

    /// Reveal path, step 1: z, chunk by chunk from what is already on chain. The first chunk
    /// closes the ACK window.
    async fn upload_z(&self, v: &PqVssSession, d: &CachedDealing) -> Result<()> {
        let chain = self.rt.chain();
        let z_len = v.layout.z_len();
        let mut up = if v.s.state_code == VSS_STATE_DEALER_REVEAL {
            chain.vss_num_z_uploaded(&v.addr).await? as usize
        } else {
            wlog!(
                "pq: [vss {}] reveal path: {} recipient(s) did not ACK",
                short(&v.addr),
                v.s.share_holder_acks.iter().filter(|a| !**a).count()
            );
            0
        };
        while up < z_len {
            let end = (up + MAX_ELEMENTS_PER_TX).min(z_len);
            chain.vss_upload_z(&v.addr, up as u64, &d.dealing.z[up..end]).await.context("on_dealer_upload_z")?;
            up = end;
        }
        Ok(())
    }

    /// Reveal path, step 2 for position `p`: its opening, chunk by chunk from what is already on
    /// chain.
    async fn reveal_opening(&self, v: &PqVssSession, d: &CachedDealing, p: usize) -> Result<()> {
        let chain = self.rt.chain();
        let r = PilviVss.reveal(&params(v), &d.dealing, p)?;
        let mut m = chain.vss_reveal_progress(&v.addr, p as u64).await? as usize;
        while m < r.elements.len() {
            let end = (m + MAX_ELEMENTS_PER_TX).min(r.elements.len());
            let salt: &[u8] = if m == 0 { &r.salt } else { &[] };
            chain
                .vss_reveal(&v.addr, p as u64, m as u64, salt, &r.elements[m..end])
                .await
                .context("on_dealer_reveal")?;
            m = end;
        }
        wlog!("pq: [vss {}] revealed position {}", short(&v.addr), p);
        Ok(())
    }

    /// The dealing for `v`, regenerated from the seed of its scope, with its ciphertexts.
    /// `create`: a missing `dkr_seed` may be sampled (only before the dealing is committed).
    async fn dealing(&self, v: &PqVssSession, create: bool) -> Result<Arc<CachedDealing>> {
        let cell = self.cell.lock().unwrap().clone();
        cell.get_or_try_init(|| self.make_dealing(v, create)).await.cloned()
    }

    /// The seed of the scope. A `dkr_seed` is created under the runtime's seed lock.
    async fn seed(&self, create: bool) -> Result<Zeroizing<[u8; 32]>> {
        let store = self.rt.store();
        match SeedSource::of(&self.scope) {
            SeedSource::Epoch(ec) => store
                .get_epoch_seed(&ec)
                .await?
                .ok_or_else(|| anyhow!("no epoch seed for epoch change {}: cannot (re)generate the dealing", addr_hex(&ec))),
            SeedSource::Dkr { old, attempt } => {
                let _creating = if create { Some(self.rt.lock_seed_creation().await) } else { None };
                keys::dkr_seed(store, &old, &attempt, create).await?.ok_or_else(|| {
                    anyhow!("no dkr_seed of attempt {}: cannot regenerate the committed dealing", addr_hex(&attempt))
                })
            }
        }
    }

    /// [`Dealer::dealing`], computed. A position with no key gets no ciphertext and a zero
    /// digest (the chain ignores it; the position can only be served by the reveal path).
    async fn make_dealing(&self, v: &PqVssSession, create: bool) -> Result<Arc<CachedDealing>> {
        let seed = self.seed(create).await?;
        let ds = keys::dealing_seed(&seed, &v.addr);
        let dealing = PilviVss.deal(&params(v), &ds)?;
        let n = v.s.share_holders.len();
        if dealing.commitments.len() != n || dealing.plaintexts.len() != n || dealing.eseeds.len() != n {
            bail!("VSS backend produced a dealing for the wrong number of positions");
        }
        let mut cts = Vec::with_capacity(n);
        let mut digests = Vec::with_capacity(n);
        for p in 0..n {
            let Some(info) = &v.s.holder_infos[p] else {
                digests.push([0u8; 32]);
                cts.push(Vec::new());
                continue;
            };
            let ek = info.xwing_key().with_context(|| format!("key of position {p}"))?;
            let ct = pke_xwing::encrypt_derand(&ek, &dealing.plaintexts[p], &keys::dealing_ad(&v.addr, p as u64), &dealing.eseeds[p])?;
            let bytes = bcs::to_bytes(&pke::Ciphertext::XWing(ct))?;
            digests.push(wire::sha3(&bytes));
            cts.push(bytes);
        }
        Ok(Arc::new(CachedDealing { dealing, cts, digests }))
    }
}

fn params(v: &PqVssSession) -> VssParams {
    VssParams { session: v.addr, layout: v.layout }
}

#[async_trait::async_trait]
impl PullHandler for Dealer {
    /// `ct_{j,p}` of the session this node deals, to the holder of position `p` only.
    async fn handle(&self, rt: &Runtime, r: &PullRequest) -> ServeResult {
        let v = rt.chain().pq_vss(&r.session).await.map_err(|e| not_ready(format!("pq_vss session not readable: {e:#}")))?;
        if v.s.dealer != rt.me() {
            return Err(rejected("this node is not the dealer of that session"));
        }
        let p = usize::try_from(r.requester_pos).map_err(rejected)?;
        if v.s.share_holders.get(p) != Some(&r.requester) {
            return Err(forbidden("the requester does not hold that position"));
        }
        match v.s.state_code {
            VSS_STATE_DEALER_COMMIT => return Err(not_ready("dealing not committed yet")),
            VSS_STATE_RECIPIENT_ACK | VSS_STATE_DEALER_REVEAL => {}
            _ => return Err(gone("session is over")),
        }
        if v.s.holder_infos[p].is_none() {
            return Err(gone("this position has no key and receives no dealing"));
        }
        if rt.is_erased(&self.scope.ns) {
            return Err(gone("the epoch change's material was erased"));
        }
        let d = self.dealing(&v, false).await.map_err(internal)?;
        if v.commitments32().map_err(rejected)? != d.dealing.commitments {
            return Err(internal(anyhow!("on-chain commitments differ from the regenerated dealing")));
        }
        Ok(wire::encode(&DealingMsg { version: WIRE_VERSION, vss_session: v.addr, position: r.requester_pos, ct: d.cts[p].clone() }))
    }
}
