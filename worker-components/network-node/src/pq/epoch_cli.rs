// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One async client per epoch this node has material of. Each walks its epoch through four
//! phases:
//!
//! 1. **Set up**, as a node of the next committee: run the epoch change that creates the epoch
//!    ([`epoch_change`], [`Role::Incoming`]) until it is over.
//! 2. **Serve**: the epoch is current, and its keys and shares in the state store answer user
//!    requests (`crate::secrets`) until the next epoch change starts. Serving is the request
//!    path's own reads; this phase only waits.
//! 3. **Hand over**, as a node of the current committee: run the epoch change that replaces the
//!    epoch ([`Role::Source`]). If it fails, back to phase 2.
//! 4. **Serve a bit more**: the epoch is no longer current, but a client that read an older
//!    network state may still address it, so the keys and shares stay for [`BUFFER_WINDOW`]. Then
//!    erase them and end.
//!
//! The maintainer only keeps this set of clients matching what each network snapshot shows
//! ([`Clients::reconcile`]); the clients themselves are the loops above.

use super::maintainer::NetworkObservation;
use super::protocols::common::{as_child, Connect};
use super::protocols::epoch_change::{self, Role};
use super::shares::erase_attempt;
use super::types::{addr_hex, Addr};
use crate::wlog;
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::watch;

/// How long an epoch's keys and shares are kept after it stops being current (phase 4).
pub const BUFFER_WINDOW: Duration = Duration::from_secs(30);

/// An attempt can fail and be replaced without advancing the epoch number.
/// The successful attempt follows its client from candidate to current, even
/// across a version handoff. Genesis and epochs without secrets have no PQ id.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Epoch {
    number: u64,
    created_by: Option<Addr>,
}

/// What the newest admitted network snapshot shows a client about its epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum View {
    /// Set up by the epoch change that is running.
    Next,
    /// The current epoch; `leaving`: the epoch change that replaces it, if one runs.
    Current { leaving: Option<Leaving> },
    /// Not current any more (the previous epoch, or older), or an attempt that failed.
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Leaving {
    session: Addr,
    /// This node is not in the next committee, so it registers its key through the current one.
    register_key: bool,
}

impl View {
    fn leaving_session(&self) -> Option<Addr> {
        match self {
            View::Current { leaving: Some(l) } => Some(l.session),
            _ => None,
        }
    }
}

/// Dropping an epoch's sender ends its client and everything it started.
#[derive(Default)]
pub(super) struct Clients {
    live: HashMap<Epoch, watch::Sender<View>>,
}

impl Clients {
    /// Match the clients to the snapshot: one for the current epoch if this node is in its
    /// committee, one for the next if it is in the running epoch change's committee, one for the
    /// previous (which ends its serve window); every other live client is told its epoch is over.
    pub(super) fn reconcile(&mut self, connect: &Connect, me: Addr, obs: &NetworkObservation) {
        self.live.retain(|_, tx| !tx.is_closed());
        let running = obs.epoch_change.as_ref().filter(|e| !e.failed);
        let mut views: Vec<(Epoch, View)> = Vec::new();
        if obs.cur_nodes.contains(&me) {
            let id = Epoch { number: obs.epoch, created_by: obs.pq_current };
            let in_next = running.is_some_and(|e| e.nxt_nodes.contains(&me));
            let leaving = running.map(|e| Leaving { session: e.session, register_key: !in_next });
            views.push((id, View::Current { leaving }));
        }
        if let Some(e) = running.filter(|e| e.nxt_nodes.contains(&me)) {
            views.push((Epoch { number: obs.epoch + 1, created_by: Some(e.session) }, View::Next));
        }
        if obs.pq_previous.is_some() {
            views.push((self.previous_id(obs), View::Retired));
        }
        for id in self.live.keys() {
            if !views.iter().any(|(v, _)| v == id) {
                views.push((*id, View::Retired));
            }
        }
        for (id, view) in views {
            self.update(connect, id, view);
        }
    }

    /// The previous epoch's id: its live client's, else a new one.
    fn previous_id(&self, obs: &NetworkObservation) -> Epoch {
        let known = self.live.keys().find(|e| e.created_by == obs.pq_previous);
        known.copied().unwrap_or(Epoch { number: obs.epoch.saturating_sub(1), created_by: obs.pq_previous })
    }

    fn update(&mut self, connect: &Connect, id: Epoch, view: View) {
        use std::collections::hash_map::Entry;
        match self.live.entry(id) {
            Entry::Vacant(entry) => {
                let (tx, rx) = watch::channel(view);
                tokio::spawn(run(id, connect.clone(), rx));
                entry.insert(tx);
            }
            Entry::Occupied(entry) => {
                entry.get().send_if_modified(|old| {
                    if *old == view {
                        return false;
                    }
                    *old = view;
                    true
                });
            }
        }
    }
}

/// The client of one epoch: its four phases.
async fn run(id: Epoch, connect: Connect, mut view: watch::Receiver<View>) {
    wlog!("network-node: [pq] starting epoch {} client", id.number);
    if set_up(&id, &connect, &mut view).await {
        serve_and_hand_over(&connect, &mut view).await;
        serve_a_bit_more(&id, &connect).await;
    }
    wlog!("network-node: [pq] stopped epoch {} client", id.number);
}

/// Phase 1. Returns whether the epoch was set up, i.e. is current or was (`false`: the attempt
/// failed, or the client stopped).
async fn set_up(id: &Epoch, connect: &Connect, view: &mut watch::Receiver<View>) -> bool {
    let initial = *view.borrow();
    if let (Some(session), View::Next) = (id.created_by, initial) {
        tokio::select! {
            _ = run_epoch_change(connect, session, Role::Incoming) => {}
            _ = view.wait_for(|v| *v == View::Retired) => {}
        }
    }
    matches!(view.wait_for(|v| *v != View::Next).await.map(|v| *v), Ok(View::Current { .. }))
}

/// Phases 2 and 3, until the epoch is retired.
async fn serve_and_hand_over(connect: &Connect, view: &mut watch::Receiver<View>) {
    let mut handed: Option<Addr> = None;
    loop {
        let seen = *view.borrow_and_update();
        match seen {
            View::Retired => return,
            View::Current { leaving: Some(l) } if handed != Some(l.session) => {
                hand_over(connect, l, view.clone()).await;
                handed = Some(l.session);
                continue;
            }
            _ => {}
        }
        if view.changed().await.is_err() {
            return;
        }
    }
}

/// Phase 3: run the epoch change `l` until it is over, or the snapshots stop showing it (it
/// failed and was replaced, or the epoch ended).
async fn hand_over(connect: &Connect, l: Leaving, mut view: watch::Receiver<View>) {
    tokio::select! {
        _ = run_epoch_change(connect, l.session, Role::Source { register: l.register_key }) => {}
        _ = view.wait_for(|v| v.leaving_session() != Some(l.session)) => {}
    }
}

/// Phase 4: the epoch's keys and shares stay for [`BUFFER_WINDOW`], then are erased.
async fn serve_a_bit_more(id: &Epoch, connect: &Connect) {
    let Some(ec) = id.created_by else { return };
    tokio::time::sleep(BUFFER_WINDOW).await;
    let erased = match connect.store().await {
        Ok(store) => erase_attempt(&store, &ec).await,
        Err(e) => Err(e),
    };
    match erased {
        Ok(0) => {}
        Ok(n) => wlog!("network-node: [pq] epoch change {} served its window: erased its material ({n} entries)", addr_hex(&ec)),
        Err(e) => wlog!("network-node: [pq] erase epoch change {}: {:#}", addr_hex(&ec), e),
    }
}

/// This node's side of epoch change `session`, until it is over.
async fn run_epoch_change(connect: &Connect, session: Addr, role: Role) {
    let cfg = epoch_change::RunConfig { connect: connect.clone(), epoch_change_session: addr_hex(&session), role };
    as_child("epoch change", session, move |rx| epoch_change::run(cfg, rx)).await
}
