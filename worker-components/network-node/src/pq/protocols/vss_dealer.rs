// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The VSS dealer: commit the dealing, serve the ciphertexts to the recipients that pull them,
//! take the public reveal path for recipients that do not ACK.
//!
//! [`RunConfig`] is the flat configuration of `network-node pq-vss-dealer`. A DKG or DKR starts
//! the dealer of its own position's VSS session the same way.
//!
//! **Dealing seed.** A dealing's randomness derives from a seed the dealer samples and stores
//! when it first deals ([`keys::stored_dealing_seed`]). Dealings are deterministic in the seed,
//! so a restarted dealer regenerates the committed dealing byte for byte. The dealer does not
//! erase the seed: the maintainer does, by tag. A DKR's dealer is an old holder, and the
//! polynomials of its mask (`a_j`, `b_j`) must become unrecoverable no later than the old share
//! (protocols.md §6.5), so a dual session's seed carries the old tag ([`Tags`]).

use super::super::chain::*;
use super::super::keys;
use super::super::chain::AptosPqChain;
use super::super::shares::{short, Tags};
use super::super::types::{addr_hex, parse_addr, Addr};
use super::super::vss::{Dealing, PilviVss, VssParams};
use super::super::wire::{self, DealingMsg, WIRE_VERSION};
use super::common::{retry, until_shutdown, Connect};
use crate::maintainer_data_server::{self, gone, internal, not_ready, Handler, ServeError, ServeResult};
use crate::wlog;
use ace_state_store::PqState;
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
    /// What the maintainer erases the dealing seed by ([`Tags`]): `tag` for a session of an
    /// epoch change, `old_tag` for a dual session (the epoch change it reshares from).
    pub tag: Option<String>,
    pub old_tag: Option<String>,
}

/// Run the dealer of `cfg.vss_session` until the session is over. It serves its dealings at its
/// peer endpoint ([`maintainer_data_server`]) for as long as it runs.
pub async fn run(cfg: RunConfig, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let (chain, store) = (cfg.connect.chain()?, cfg.connect.store().await?);
    let port = cfg.connect.peer_port()?;
    let session = parse_addr(&normalize_account_addr(&cfg.vss_session))?;
    if chain.pq_vss(&session).await?.s.dealer != chain.me() {
        bail!("this node is not the dealer of the VSS session");
    }
    let tags = Tags { new: cfg.tag.clone(), old: cfg.old_tag.clone() };
    let dealer = Arc::new(Dealer { chain: chain.clone(), store, session, tags, port, cell: Mutex::new(Arc::default()) });
    wlog!("pq: [vss {}] dealing as {}", short(&session), addr_hex(&chain.me()));
    until_shutdown(shutdown_rx, dealer.work()).await
}

struct CachedDealing {
    dealing: Dealing,
    /// BCS(`pke::Ciphertext`) per global position.
    cts: Vec<Vec<u8>>,
    digests: Vec<[u8; 32]>,
}

struct Dealer {
    chain: Arc<AptosPqChain>,
    store: Arc<PqState>,
    session: Addr,
    tags: Tags,
    /// The port of the maintainer data server the dealings are served on.
    port: u16,
    /// The regenerated dealing, computed once however many callers (dealer work, concurrent
    /// serves) ask for it at the same time. A cache only.
    cell: Mutex<Arc<OnceCell<Arc<CachedDealing>>>>,
}

impl Dealer {
    async fn work(self: &Arc<Self>) -> Result<()> {
        loop {
            self.chain.refresh_versions().await;
            if !retry("vss dealer", &self.session, self.advance().await).await {
                return Ok(());
            }
        }
    }

    async fn advance(self: &Arc<Self>) -> Result<bool> {
        let v = self.chain.pq_vss(&self.session).await?;
        self.serve_dealings(&v).await?;
        if v.is_terminal() {
            *self.cell.lock().unwrap() = Arc::default();
            return Ok(true);
        }
        if v.s.dealer != self.chain.me() {
            bail!("unexpected dealer for VSS session");
        }
        self.deal_or_reveal(&v).await?;
        Ok(false)
    }

    /// Serve (again) the dealing of every position that has a key.
    async fn serve_dealings(self: &Arc<Self>, v: &PqVssSession) -> Result<()> {
        for (p, info) in v.s.holder_infos.iter().enumerate() {
            if info.is_some() {
                let handler = Arc::new(DealingAt { dealer: self.clone(), position: p });
                maintainer_data_server::serve(self.port, &wire::dealing_path(&self.session, p as u64), handler).await?;
            }
        }
        Ok(())
    }

    async fn deal_or_reveal(&self, v: &PqVssSession) -> Result<()> {
        match v.s.state_code {
            VSS_STATE_DEALER_COMMIT => {
                let d = self.dealing(v, true).await?;
                self.chain.vss_commit(&v.addr, &d.dealing.commitments, &d.digests, &d.dealing.z_hash).await?;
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
                    let now = self.chain.now_micros().await?;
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
        let chain = &self.chain;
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
        let chain = &self.chain;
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

    /// The dealing for `v`, regenerated from the stored seed, with its ciphertexts.
    /// `create`: a missing seed may be sampled (only before the dealing is committed).
    async fn dealing(&self, v: &PqVssSession, create: bool) -> Result<Arc<CachedDealing>> {
        let cell = self.cell.lock().unwrap().clone();
        cell.get_or_try_init(|| self.make_dealing(v, create)).await.cloned()
    }

    /// The dealing seed ([`keys::stored_dealing_seed`]).
    async fn seed(&self, v: &PqVssSession, create: bool) -> Result<Zeroizing<[u8; 32]>> {
        keys::stored_dealing_seed(&self.store, self.tags.dealer_slot(v), &self.session, create)
            .await?
            .ok_or_else(|| anyhow!("no dealing seed for VSS session {}: cannot regenerate the committed dealing", short(&self.session)))
    }

    /// [`Dealer::dealing`], computed. A position with no key gets no ciphertext and a zero
    /// digest (the chain ignores it; the position can only be served by the reveal path).
    async fn make_dealing(&self, v: &PqVssSession, create: bool) -> Result<Arc<CachedDealing>> {
        let seed = self.seed(v, create).await?;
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

/// The dealing of one position.
struct DealingAt {
    dealer: Arc<Dealer>,
    position: usize,
}

#[async_trait::async_trait]
impl Handler for DealingAt {
    /// `ct_{j,p}` of the session this node deals, for the position `p`.
    async fn handle(&self) -> ServeResult {
        let (dealer, p) = (&self.dealer, self.position);
        let v = dealer.chain.pq_vss(&dealer.session).await.map_err(|e| not_ready(format!("pq_vss session not readable: {e:#}")))?;
        if v.s.dealer != dealer.chain.me() {
            return Err(ServeError::Rejected("this node is not the dealer of that session".into()));
        }
        match v.s.state_code {
            VSS_STATE_DEALER_COMMIT => return Err(not_ready("dealing not committed yet")),
            VSS_STATE_RECIPIENT_ACK | VSS_STATE_DEALER_REVEAL => {}
            _ => return Err(gone("session is over")),
        }
        if v.s.holder_infos[p].is_none() {
            return Err(gone("this position has no key and receives no dealing"));
        }
        let d = dealer.dealing(&v, false).await.map_err(internal)?;
        if v.commitments32().map_err(|e| ServeError::Rejected(e.to_string()))? != d.dealing.commitments {
            return Err(internal(anyhow!("on-chain commitments differ from the regenerated dealing")));
        }
        Ok(wire::encode(&DealingMsg { version: WIRE_VERSION, vss_session: v.addr, position: p as u64, ct: d.cts[p].clone() }))
    }
}
