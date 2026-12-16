// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! How [`PqNode::tick`] runs the node's work: every unit of work is a task of its own, so all
//! sessions progress at once and nothing slow (a reveal path, a peer that does not answer, a
//! transaction waiting to commit) holds up anything else.
//!
//! A tick starts one [`Work`] item per session of the view (and the epoch-key registration when
//! its target changed) and returns without waiting for them. A `pq_dkg` / `pq_dkr` item reads
//! its session, starts an item for every VSS session this node still has work in, then touches
//! the session and starts items for the VSS sessions the touch created; after the dealing phase
//! it computes the DKG share, or starts the DKR's old-holder and new-holder items. A VSS item
//! handles this node's recipient positions (pull, verify, store, ACK; its positions
//! concurrently) and starts the dealer item of the session this node deals (commit, or the
//! reveal path).
//!
//! **In flight.** Items are keyed by (session, role). An item that is still running is not
//! started again: the next tick skips it and starts everything else, including work on sessions
//! that appeared meanwhile, and the item runs again on the first tick after it finished. So a
//! dealer's reveal path never delays its ACKs in other sessions, and no item runs twice at once
//! (two copies would race on the same pulls and transactions).
//!
//! The chain traffic of all items together is capped by `LimitedChain` (`pq/limits.rs`), pulls
//! per peer by [`super::PqConfig::max_pulls_per_peer`].

use super::super::chain::{PqDkrSession, SessionKind};
use super::super::keys::{self, KeyAction};
use super::super::types::{addr_hex, Addr};
use super::{short, PqNode, PqView, Role, SeedSource};
use crate::wlog;
use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;
use tokio::sync::watch;

/// A unit of work, keyed by session and role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Work {
    /// Register this node's epoch key for the view's epoch change.
    Key,
    /// A `pq_dkg` / `pq_dkr` session.
    Session(Addr),
    /// A `pq_vss` session: this node's recipient positions; starts [`Work::Dealer`].
    Vss(Addr),
    /// The `pq_vss` session this node deals: commit, or the reveal path.
    Dealer(Addr),
    /// A frozen `pq_dkr` as old holder: prepare the masked opening.
    OldHolder(Addr),
    /// A frozen `pq_dkr` as new holder: pull the masked openings, assemble the new share, post
    /// the digest.
    NewHolder(Addr),
}

/// The work items in flight.
pub(super) struct InFlight {
    items: watch::Sender<HashSet<Work>>,
}

/// An item's place in [`InFlight`], given back when dropped (also when its task panics).
struct Claim {
    owner: Arc<InFlight>,
    work: Work,
}

impl InFlight {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(InFlight { items: watch::Sender::new(HashSet::new()) })
    }

    /// Claim `work` unless it is in flight already.
    fn claim(self: &Arc<Self>, work: Work) -> Option<Claim> {
        self.items
            .send_if_modified(|s| s.insert(work))
            .then(|| Claim { owner: self.clone(), work })
    }

    /// Wait until nothing is in flight.
    async fn idle(&self) {
        let _ = self.items.subscribe().wait_for(HashSet::is_empty).await;
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.owner.items.send_modify(|s| {
            s.remove(&self.work);
        });
    }
}

/// What the items of a VSS session need from its parent DKG / DKR.
#[derive(Clone, Copy, Debug)]
pub(super) struct VssCtx {
    /// The parent's attempt (its epoch change): nothing is done once it is erased.
    pub(super) attempt: Addr,
    /// Where this node takes its dealing seed from if it deals the session; `None`: do not deal.
    pub(super) seed: Option<SeedSource>,
}

impl PqNode {
    /// One pass over `view`: start the work of every session in it (module docs). Returns without
    /// waiting for that work; errors are logged per item.
    pub async fn tick(self: &Arc<Self>, view: &PqView) {
        self.prune_opening_caches().await;
        let target = view.epoch_change;
        if *self.key_target_done.lock().unwrap() != Some(target) {
            let n = self.clone();
            self.start(Work::Key, async move { n.key_step(target).await });
        }
        for s in view.sessions.iter().copied() {
            let n = self.clone();
            self.start(Work::Session(s), async move { n.session_step(&s).await });
        }
    }

    /// Wait until no work is in flight, including work started by work (tests drive nodes tick by
    /// tick with it).
    pub async fn settled(&self) {
        self.inflight.idle().await;
    }

    /// Run `task` as `work`, unless `work` is in flight already.
    fn start(&self, work: Work, task: impl Future<Output = ()> + Send + 'static) {
        if let Some(claim) = self.inflight.claim(work) {
            tokio::spawn(async move {
                let _claim = claim;
                task.await
            });
        }
    }

    /// Make sure this node's epoch key for `target` is registered: `Some(ec)` the running
    /// attempt's epoch change, `None` any key (bootstrap; `keys`).
    async fn key_step(&self, target: Option<Addr>) {
        let r = match &target {
            Some(ec) => keys::ensure_attempt_key(self.chain.as_ref(), &self.store, ec).await.map(Some),
            None => keys::ensure_bootstrap_key(self.chain.as_ref(), &self.store).await,
        };
        let target_hex = target.as_ref().map(addr_hex);
        match r {
            Ok(Some(KeyAction::Registered { epoch_change, fresh_seed })) => wlog!(
                "pq: registered X-Wing epoch key for epoch change {} (fresh_seed={})",
                addr_hex(&epoch_change),
                fresh_seed
            ),
            Ok(Some(KeyAction::Unusable { epoch_change })) => wlog!(
                "pq: WARNING: the key registered for epoch change {} has no epoch seed in the store \
                 (lost?); this node cannot receive shares in this epoch change",
                addr_hex(&epoch_change)
            ),
            Ok(_) => {}
            // Retried every tick; logged once per target (e.g. pq_share_key not deployed).
            Err(e) => {
                return self.warn_once(format!("key/{target_hex:?}"), || {
                    format!("pq: epoch key (target epoch change {target_hex:?}): {e:#} (retrying)")
                })
            }
        }
        *self.key_target_done.lock().unwrap() = Some(target);
    }

    async fn session_step(self: &Arc<Self>, s: &Addr) {
        let r = match self.chain.session_kind(s).await {
            Ok(SessionKind::PqDkg) => self.dkg_step(s).await,
            Ok(SessionKind::PqDkr) => self.dkr_step(s).await,
            Ok(SessionKind::Other) => Ok(()),
            Err(e) => Err(e),
        };
        if let Err(e) = r {
            wlog!("pq: session {}: {:#}", addr_hex(s), e);
        }
    }

    /// Start the item of each of `sessions` (VSS sessions of one DKG / DKR) that this node still
    /// has work in.
    pub(super) fn start_vss(self: &Arc<Self>, sessions: &[Addr], ctx: VssCtx) {
        for v in sessions.iter().copied() {
            if self.is_done(&v, Role::Vss) {
                continue;
            }
            let n = self.clone();
            self.start(Work::Vss(v), async move { n.vss_item(&v, ctx).await });
        }
    }

    async fn vss_item(self: &Arc<Self>, v_addr: &Addr, ctx: VssCtx) {
        if self.is_erased(&ctx.attempt) {
            return;
        }
        let r = match self.chain.pq_vss(v_addr).await {
            Ok(v) => self.vss_step(v, ctx).await,
            Err(e) => Err(e),
        };
        if let Err(e) = r {
            wlog!("pq: [vss {}] {:#}", short(v_addr), e);
        }
    }

    /// Start the dealer item of `v`, which this node deals. It reads the session afresh: an item
    /// that just finished may have moved it on.
    pub(super) fn start_dealer(self: &Arc<Self>, v: Addr, src: SeedSource, attempt: Addr) {
        let n = self.clone();
        self.start(Work::Dealer(v), async move {
            if n.is_erased(&attempt) {
                return;
            }
            let r = match n.chain.pq_vss(&v).await {
                Ok(s) if s.is_terminal() => Ok(()),
                Ok(s) => n.dealer_step(&s, src).await,
                Err(e) => Err(e),
            };
            if let Err(e) = r {
                wlog!("pq: [vss {}] dealer: {:#}", short(&v), e);
            }
        });
    }

    /// Start the old-holder item of frozen DKR `d` (this node is old holder `i`).
    pub(super) fn start_old_holder(self: &Arc<Self>, d_addr: Addr, d: &PqDkrSession, i: usize, old: Addr) {
        let (n, d) = (self.clone(), d.clone());
        self.start(Work::OldHolder(d_addr), async move {
            if let Err(e) = n.old_holder_step(&d_addr, &d, i, &old).await {
                wlog!("pq: [dkr {}] old holder {}: {:#}", short(&d_addr), i, e);
            }
        });
    }

    /// Start the new-holder item of frozen DKR `d` (this node is new holder `k`).
    pub(super) fn start_new_holder(self: &Arc<Self>, d_addr: Addr, d: &PqDkrSession, k: usize, ec: Addr) {
        let (n, d) = (self.clone(), d.clone());
        self.start(Work::NewHolder(d_addr), async move {
            if let Err(e) = n.new_holder_step(&d_addr, &d, k, &ec).await {
                wlog!("pq: [dkr {}] new holder {}: {:#}", short(&d_addr), k, e);
            }
        });
    }
}
