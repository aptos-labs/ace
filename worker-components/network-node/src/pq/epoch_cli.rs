//! One async client per epoch this node still has a part in. It is a level-triggered loop over
//! what the latest network snapshot shows about its epoch ([`View`]), and each view is one phase:
//!
//! 1. **Set up** (`Next`), as a node of the next committee: run the epoch change that creates the
//!    epoch ([`epoch_change`], [`Role::Incoming`]).
//! 2. **Serve** (`Current`, nothing leaving): the epoch is current, and its keys and shares in the
//!    state store answer user requests (`crate::secrets`). Serving is the request path's own
//!    reads; this phase runs nothing.
//! 3. **Hand over** (`Current`, an epoch change leaving), as a node of the current committee: run
//!    that epoch change ([`Role::Source`]). If it fails and is replaced, the next view names the
//!    replacement.
//! 4. **Grace** (`Retired`): the epoch is over but a client that read an older network state may
//!    still address it, so its keys and shares stay served. Nothing runs here either; the
//!    maintainer erases the material when the window has passed ([`crate::pq::retention`]).
//!
//! The maintainer asks for the clients the snapshot calls for, every iteration
//! ([`Clients::reconcile`]): the current epoch's, the next one's while an epoch change runs, and
//! the previous one's during its grace. A client it stops asking for ends after a TTL; so does
//! what a client runs, once the client stops asking for it. Nothing is told to stop on a
//! decision: a restarted node finds the same views and the same clients.

use super::maintainer::NetworkObservation;
use super::protocols::common::{Children, Connect, POLL_INTERVAL};
use super::protocols::epoch_change::{self, Role};
use super::types::{addr_hex, Addr};
use crate::wlog;
use ace_state_store::epoch_change_hex;
use anyhow::Result;
use std::collections::HashMap;
use tokio::sync::{oneshot, watch};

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
    /// Set up by the epoch change that is running; `old`: the epoch change that set up the
    /// current epoch, the one it reshares from.
    Next { old: Option<Addr> },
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

/// The epoch clients, and the latest view each was given.
#[derive(Default)]
pub(super) struct Clients {
    views: HashMap<Epoch, watch::Sender<View>>,
    clients: Children<Epoch>,
}

impl Clients {
    /// Ask for the clients the snapshot calls for: one for the current epoch if this node is in
    /// its committee, one for the next if it is in the running epoch change's committee, one for
    /// the previous while `grace`. Every other client's epoch is over: it is shown `Retired`
    /// (a candidate that failed, say) and not asked for.
    pub(super) fn reconcile(&mut self, connect: &Connect, me: Addr, obs: &NetworkObservation, grace: bool) {
        let running = obs.epoch_change.as_ref().filter(|e| !e.failed);
        let mut wanted: Vec<(Epoch, View)> = Vec::new();
        if obs.cur_nodes.contains(&me) {
            let id = Epoch { number: obs.epoch, created_by: obs.pq_current };
            let in_next = running.is_some_and(|e| e.nxt_nodes.contains(&me));
            let leaving = running.map(|e| Leaving { session: e.session, register_key: !in_next });
            wanted.push((id, View::Current { leaving }));
        }
        if let Some(e) = running.filter(|e| e.nxt_nodes.contains(&me)) {
            wanted.push((Epoch { number: obs.epoch + 1, created_by: Some(e.session) }, View::Next { old: obs.pq_current }));
        }
        if let (true, Some(previous)) = (grace, obs.pq_previous) {
            wanted.push((Epoch { number: obs.epoch.saturating_sub(1), created_by: Some(previous) }, View::Retired));
        }
        for (id, tx) in &self.views {
            if !wanted.iter().any(|(w, _)| w == id) {
                tx.send_if_modified(|v| std::mem::replace(v, View::Retired) != View::Retired);
            }
        }
        for (id, view) in wanted {
            let tx = self.views.entry(id).or_insert_with(|| watch::channel(view).0);
            tx.send_if_modified(|old| std::mem::replace(old, view) != view);
            let label = format!("epoch {} client", id.number);
            self.clients.ensure(id, &label, |stop| run(id, connect.clone(), tx.subscribe(), stop));
        }
        self.clients.sweep();
        self.views.retain(|id, _| self.clients.contains(id));
    }
}

/// The client of one epoch: each iteration, whatever its view calls for is asked for again.
async fn run(id: Epoch, connect: Connect, mut view: watch::Receiver<View>, mut stop: oneshot::Receiver<()>) -> Result<()> {
    wlog!("network-node: [pq] starting epoch {} client", id.number);
    let mut epoch_changes: Children<Addr> = Children::default();
    loop {
        let seen = *view.borrow_and_update();
        ensure_epoch_change(&mut epoch_changes, &connect, &id, seen);
        tokio::select! {
            _ = &mut stop => break,
            changed = view.changed() => if changed.is_err() { break },
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    }
    wlog!("network-node: [pq] stopped epoch {} client", id.number);
    Ok(())
}

/// Phases 1 and 3 run an epoch change; the others run nothing.
fn ensure_epoch_change(children: &mut Children<Addr>, connect: &Connect, id: &Epoch, view: View) {
    match view {
        View::Next { old } => {
            if let Some(session) = id.created_by {
                start_epoch_change(children, connect, session, Role::Incoming, old);
            }
        }
        View::Current { leaving: Some(l) } => {
            start_epoch_change(children, connect, l.session, Role::Source { register: l.register_key }, id.created_by)
        }
        View::Current { leaving: None } | View::Retired => {}
    }
}

/// This node's side of epoch change `session`. Its material is tagged with the attempt
/// (`session`) and the epoch change it reshares from (`old_ec`), which is what the maintainer
/// erases it by ([`crate::pq::retention`]).
fn start_epoch_change(children: &mut Children<Addr>, connect: &Connect, session: Addr, role: Role, old_ec: Option<Addr>) {
    let cfg = epoch_change::RunConfig {
        connect: connect.clone(),
        epoch_change_session: addr_hex(&session),
        role,
        tag: Some(epoch_change_hex(&session)),
        old_tag: old_ec.map(|ec| epoch_change_hex(&ec)),
    };
    children.ensure(session, &format!("epoch change {}", hex::encode(&session[..4])), move |stop| epoch_change::run(cfg, stop));
}
