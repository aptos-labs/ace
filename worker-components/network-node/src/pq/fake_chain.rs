// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! In-process simulator of `pq_share_key`, `pq_vss`, `pq_dkg` and `pq_dkr` for the node tests,
//! plus an in-process transport.
//!
//! The state machines mirror the Move modules (states, aborts, ACK window, reveal cap, the
//! dealing phase of `pq_dkg` / `pq_dkr` with its deadline, Q / Q_ρ = every successful session
//! and cancellation of the rest, digest quorum, the attempt's key set, cancel on FAILED,
//! protected epoch changes). Reveal verification is delegated to the VSS backend's
//! `share_from_reveal` (the real backend runs the same commitment and relation checks as
//! `pq_vss::on_dealer_reveal`). The epoch change itself is not simulated: tests play its part
//! (key set snapshot, creating sub-sessions, FAILED → cancel) and build the network snapshots
//! the maintainer would act on.

use super::chain::*;
use super::transport::{FetchError, PqServe, PqTransport, ServeError};
use super::types::{fault_bound, threshold, Addr, VssLayout};
use super::vss::{CommitView, Reveal, VssBackend, VssParams, OPENING_ELEMENTS};
use super::wire::ed25519_auth_key;
use anyhow::{anyhow, bail, ensure, Result};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vss_common::pke_xwing;

struct Vss {
    s: PqVssSessionBcs,
    layout: VssLayout,
    z: Vec<Vec<u64>>,
    /// position → (salt, elements so far)
    reveals: HashMap<u64, ([u8; 32], Vec<Vec<u64>>)>,
}

/// `pq_vss::KeySet`: an attempt's epoch change and the nodes that had a key registered for
/// exactly that epoch change when the snapshot was taken (AWAIT_KEYS ended).
#[derive(Clone, Debug)]
pub struct KeySet {
    pub epoch_change: Addr,
    has_key: HashSet<Addr>,
}

impl KeySet {
    /// `pq_vss::key_set_pins`: `Some(epoch_change)` for a node with a key, `None` otherwise.
    fn pins(&self, nodes: &[Addr]) -> Vec<Option<Addr>> {
        nodes.iter().map(|n| self.has_key.contains(n).then_some(self.epoch_change)).collect()
    }
}

#[derive(Default)]
struct State {
    now: u64,
    next_addr: u64,
    auth: HashMap<Addr, [u8; 32]>,
    keys: HashMap<Addr, Vec<(Addr, pke_xwing::EncryptionKey)>>,
    /// `pq_share_key::protected_epoch_changes` (set by `network`; empty in these tests).
    protected: Vec<Addr>,
    dkgs: HashMap<Addr, PqDkgSession>,
    dkrs: HashMap<Addr, PqDkrSession>,
    vss: HashMap<Addr, Vss>,
    txns: u64,
    reads: HashMap<Addr, usize>,
}

pub struct FakeWorld {
    st: Mutex<State>,
    vss: Arc<dyn VssBackend>,
    /// Account → how long its transactions take to commit (none: at once).
    latency: Mutex<HashMap<Addr, Duration>>,
    /// Every transaction, in commit order.
    log: Mutex<Vec<Txn>>,
}

/// What a transaction called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxnKind {
    RegisterKey,
    Touch,
    Commit,
    Ack,
    UploadZ,
    Reveal,
    Digest,
}

/// A transaction as committed (or aborted), at the tokio time it did.
#[derive(Clone, Debug)]
pub struct Txn {
    pub who: Addr,
    pub kind: TxnKind,
    /// The session it was sent to (the sender's own account for key registration).
    pub target: Addr,
    pub ok: bool,
    pub at: tokio::time::Instant,
}

impl State {
    fn new_addr(&mut self, tag: u8) -> Addr {
        self.next_addr += 1;
        let mut a = [0u8; 32];
        a[0] = 0xa0 | tag;
        a[24..].copy_from_slice(&self.next_addr.to_be_bytes());
        a
    }

    /// `pq_vss::new_session_with_pins` / `new_dual_session_with_pins`.
    fn create_vss(&mut self, dealer: Addr, holders: Vec<Addr>, layout: VssLayout, pins: Vec<Option<Addr>>) -> Result<Addr> {
        ensure!(pins.len() == holders.len(), "E_INVALID_PINS");
        let n = holders.len();
        let (t, old_size, new_threshold) = match layout {
            VssLayout::Single { t, .. } => (t, 0, 0),
            VssLayout::Dual { n_old, t_old, t_new, .. } => (t_old, n_old as u64, t_new as u64),
        };
        let addr = self.new_addr(1);
        self.vss.insert(
            addr,
            Vss {
                s: PqVssSessionBcs {
                    dealer,
                    share_holders: holders,
                    threshold: t as u64,
                    recipient_keys: pins,
                    state_code: VSS_STATE_DEALER_COMMIT,
                    deal_time_micros: 0,
                    commitments: vec![],
                    ct_digests: vec![],
                    challenge_seed: vec![],
                    z_hash: vec![],
                    share_holder_acks: vec![false; n],
                    reveal_verified: vec![false; n],
                    old_size,
                    new_threshold,
                },
                layout,
                z: vec![],
                reveals: HashMap::new(),
            },
        );
        Ok(addr)
    }

    fn vss_mut(&mut self, a: &Addr) -> Result<&mut Vss> {
        self.vss.get_mut(a).ok_or_else(|| anyhow!("no pq_vss session"))
    }

    fn mark_success(v: &mut Vss) {
        v.s.state_code = VSS_STATE_SUCCESS;
    }

    fn completed(&self, a: &Addr) -> bool {
        self.vss.get(a).is_some_and(|v| v.s.state_code == VSS_STATE_SUCCESS)
    }

    fn dead(&self, a: &Addr) -> bool {
        self.vss
            .get(a)
            .is_some_and(|v| matches!(v.s.state_code, VSS_STATE_FAILED | VSS_STATE_CANCELLED))
    }

    /// `pq_vss::dealing_phase_result(sessions, start)`: (done, failed).
    fn dealing_phase_result(&self, sessions: &[Addr], start: u64) -> (bool, bool) {
        let n = sessions.len();
        let quorum = n - fault_bound(n);
        let success = sessions.iter().filter(|v| self.completed(v)).count();
        let dead = sessions.iter().filter(|v| self.dead(v)).count();
        let open = n - success - dead;
        let deadline_passed = self.now >= start + DEALING_PHASE_MICROS;
        if n - dead < quorum || (deadline_passed && success < quorum) {
            return (false, true);
        }
        (success >= quorum && (open == 0 || deadline_passed), false)
    }

    /// `pq_vss::cancel` of every non-terminal session in `sessions`.
    fn cancel_vss(&mut self, sessions: &[Addr]) {
        for a in sessions {
            if let Some(v) = self.vss.get_mut(a) {
                if !matches!(v.s.state_code, VSS_STATE_SUCCESS | VSS_STATE_FAILED | VSS_STATE_CANCELLED) {
                    v.s.state_code = VSS_STATE_CANCELLED;
                }
            }
        }
    }
}

impl FakeWorld {
    pub fn new(vss: Arc<dyn VssBackend>) -> Arc<Self> {
        Arc::new(FakeWorld {
            st: Mutex::new(State { now: 1_000_000_000, ..Default::default() }),
            vss,
            latency: Mutex::new(HashMap::new()),
            log: Mutex::new(Vec::new()),
        })
    }

    /// From now on, transactions of `who` take `latency` (tokio time) to commit: the call returns
    /// after that, and the chain state changes then.
    pub fn set_latency(&self, who: Addr, latency: Duration) {
        self.latency.lock().unwrap().insert(who, latency);
    }

    /// Every transaction so far, in commit order.
    pub fn txn_log(&self) -> Vec<Txn> {
        self.log.lock().unwrap().clone()
    }

    /// Touch `pq_dkg` / `pq_dkr` session `a` until all its VSS sessions exist (state
    /// VSS_IN_PROGRESS), as its participants' touches would; not logged as transactions.
    pub fn start_dealing_phase(&self, a: &Addr) {
        let mut st = self.st.lock().unwrap();
        loop {
            if let Some(g) = st.dkgs.get(a) {
                if g.state != DKG_STATE_START_VSSS {
                    return;
                }
                FakeWorld::dkg_touch(&mut st, a).unwrap();
            } else {
                if st.dkrs[a].state_code != DKR_STATE_START_VSSS {
                    return;
                }
                FakeWorld::dkr_touch(&mut st, a).unwrap();
            }
        }
    }

    pub fn add_account(&self, me: Addr, vk: &ed25519_dalek::VerifyingKey) {
        self.st.lock().unwrap().auth.insert(me, ed25519_auth_key(&vk.to_bytes()));
    }

    pub fn advance(&self, micros: u64) {
        self.st.lock().unwrap().now += micros;
    }

    pub fn session_reads(&self, id: &Addr) -> usize {
        self.st.lock().unwrap().reads.get(id).copied().unwrap_or_default()
    }

    pub fn txns(&self) -> u64 {
        self.st.lock().unwrap().txns
    }

    /// `pq_vss::key_set_snapshot(epoch_change, nodes)`: taken by the epoch change when
    /// AWAIT_KEYS ends.
    pub fn key_set_snapshot(&self, epoch_change: &Addr, nodes: &[Addr]) -> KeySet {
        let st = self.st.lock().unwrap();
        let has_key = nodes
            .iter()
            .filter(|n| st.keys.get(*n).is_some_and(|ks| ks.iter().any(|(e, _)| e == epoch_change)))
            .copied()
            .collect();
        KeySet { epoch_change: *epoch_change, has_key }
    }

    /// The address of a new epoch-change session of an attempt (the session is not simulated).
    pub fn new_epoch_change(&self) -> Addr {
        self.st.lock().unwrap().new_addr(4)
    }

    /// The epoch change goes to FAILED: every unfinished sub-session is cancelled
    /// (`pq_dkg::cancel` / `pq_dkr::cancel`).
    pub fn fail_epoch_change(&self, dkgs: &[Addr], dkrs: &[Addr]) {
        let mut st = self.st.lock().unwrap();
        for g in dkgs {
            let Some(mut s) = st.dkgs.get(g).cloned() else { continue };
            if s.state != DKG_STATE_DONE {
                s.state = DKG_STATE_FAIL;
                st.cancel_vss(&s.vss_sessions);
            }
            st.dkgs.insert(*g, s);
        }
        for d in dkrs {
            let Some(mut s) = st.dkrs.get(d).cloned() else { continue };
            if s.state_code != DKR_STATE_DONE && s.state_code != DKR_STATE_FAIL {
                s.state_code = DKR_STATE_FAIL;
                st.cancel_vss(&s.vss_sessions);
            }
            st.dkrs.insert(*d, s);
        }
    }

    /// `pq_dkg::new_session` (the epoch change's caller) with the attempt's key set.
    pub fn new_pq_dkg(&self, workers: Vec<Addr>, key_set: &KeySet) -> Addr {
        let epoch_change = key_set.epoch_change;
        let worker_keys = key_set.pins(&workers);
        let mut st = self.st.lock().unwrap();
        let addr = st.new_addr(2);
        let t = threshold(workers.len()) as u64;
        st.dkgs.insert(
            addr,
            PqDkgSession {
                caller: [0; 32],
                workers,
                threshold: t,
                expected_usage: 0,
                note: String::new(),
                state: DKG_STATE_START_VSSS,
                vss_sessions: vec![],
                qualified: vec![],
                epoch_change,
                worker_keys,
                vss_start_micros: 0,
            },
        );
        addr
    }

    /// `pq_dkr::new_session` with the attempt's key set.
    pub fn new_pq_dkr(&self, previous: Addr, new_nodes: Vec<Addr>, key_set: &KeySet) -> Result<Addr> {
        let epoch_change = key_set.epoch_change;
        let mut st = self.st.lock().unwrap();
        let (original, old_epoch_change, current, t) = if let Some(g) = st.dkgs.get(&previous) {
            ensure!(g.state == DKG_STATE_DONE, "E_SECRET_SRC_NOT_COMPLETED");
            (previous, g.epoch_change, g.workers.clone(), g.threshold)
        } else if let Some(d) = st.dkrs.get(&previous) {
            ensure!(d.state_code == DKR_STATE_DONE, "E_SECRET_SRC_NOT_COMPLETED");
            (d.original_session, d.epoch_change, d.new_nodes.clone(), d.new_threshold)
        } else {
            bail!("E_SECRET_SRC_NOT_COMPLETED");
        };
        let addr = st.new_addr(3);
        let nt = threshold(new_nodes.len()) as u64;
        let old_keys = key_set.pins(&current);
        let new_keys = key_set.pins(&new_nodes);
        st.dkrs.insert(
            addr,
            PqDkrSession {
                caller: [0; 32],
                original_session: original,
                previous_session: previous,
                old_epoch_change,
                expected_usage: 0,
                note: String::new(),
                current_nodes: current,
                current_threshold: t,
                new_nodes,
                new_threshold: nt,
                state_code: DKR_STATE_START_VSSS,
                vss_sessions: vec![],
                q_rho: vec![],
                new_holder_digests: vec![],
                agreed_digest: vec![],
                epoch_change,
                old_keys,
                new_keys,
                vss_start_micros: 0,
                opening_deadline_micros: 0,
            },
        );
        Ok(addr)
    }

    /// The epoch changes `worker` has a `pq_share_key` key registered for, in registration order.
    pub fn key_epoch_changes(&self, worker: &Addr) -> Vec<Addr> {
        let st = self.st.lock().unwrap();
        st.keys.get(worker).map(|ks| ks.iter().map(|(e, _)| *e).collect()).unwrap_or_default()
    }

    pub fn dkg(&self, a: &Addr) -> PqDkgSession {
        self.st.lock().unwrap().dkgs[a].clone()
    }

    pub fn dkr(&self, a: &Addr) -> PqDkrSession {
        self.st.lock().unwrap().dkrs[a].clone()
    }

    pub fn vss_state(&self, a: &Addr) -> (u8, Vec<bool>, Vec<bool>) {
        let st = self.st.lock().unwrap();
        let v = &st.vss[a];
        (v.s.state_code, v.s.share_holder_acks.clone(), v.s.reveal_verified.clone())
    }

    /// Per-node chain client.
    pub fn client(self: &Arc<Self>, me: Addr) -> Arc<FakeChain> {
        Arc::new(FakeChain { world: self.clone(), me })
    }

    fn dkg_touch(st: &mut State, a: &Addr) -> Result<()> {
        let mut g = st.dkgs.get(a).cloned().ok_or_else(|| anyhow!("no pq_dkg"))?;
        if g.state == DKG_STATE_START_VSSS {
            let idx = g.vss_sessions.len();
            if idx >= g.workers.len() {
                g.state = DKG_STATE_VSS_IN_PROGRESS;
                g.vss_start_micros = st.now;
            } else {
                let n = g.workers.len();
                let pins = g.worker_keys.clone();
                let v = st.create_vss(g.workers[idx], g.workers.clone(), VssLayout::Single { n, t: threshold(n) }, pins)?;
                g.vss_sessions.push(v);
            }
        } else if g.state == DKG_STATE_VSS_IN_PROGRESS {
            let (done, fail) = st.dealing_phase_result(&g.vss_sessions, g.vss_start_micros);
            if done || fail {
                st.cancel_vss(&g.vss_sessions);
                if done {
                    g.qualified = g.vss_sessions.iter().map(|v| st.completed(v)).collect();
                    g.state = DKG_STATE_DONE;
                } else {
                    g.state = DKG_STATE_FAIL;
                }
            }
        }
        st.dkgs.insert(*a, g);
        Ok(())
    }

    fn dkr_touch(st: &mut State, a: &Addr) -> Result<()> {
        let mut d = st.dkrs.get(a).cloned().ok_or_else(|| anyhow!("no pq_dkr"))?;
        if d.state_code == DKR_STATE_START_VSSS {
            let idx = d.vss_sessions.len();
            if idx >= d.current_nodes.len() {
                d.state_code = DKR_STATE_VSS_IN_PROGRESS;
                d.vss_start_micros = st.now;
            } else {
                let mut holders = d.current_nodes.clone();
                holders.extend(d.new_nodes.iter().copied());
                let layout = VssLayout::Dual {
                    n_old: d.current_nodes.len(),
                    t_old: d.current_threshold as usize,
                    n_new: d.new_nodes.len(),
                    t_new: d.new_threshold as usize,
                };
                let mut pins = d.old_keys.clone();
                pins.extend(d.new_keys.iter().copied());
                let v = st.create_vss(d.current_nodes[idx], holders, layout, pins)?;
                d.vss_sessions.push(v);
            }
        } else if d.state_code == DKR_STATE_VSS_IN_PROGRESS {
            let (done, fail) = st.dealing_phase_result(&d.vss_sessions, d.vss_start_micros);
            if done || fail {
                st.cancel_vss(&d.vss_sessions);
                if done {
                    d.q_rho = (0..d.vss_sessions.len())
                        .filter(|&j| st.completed(&d.vss_sessions[j]))
                        .map(|j| j as u64)
                        .collect();
                    d.new_holder_digests = vec![vec![]; d.new_nodes.len()];
                    d.opening_deadline_micros = st.now + 300_000_000; // pq_dkr::OPENING_WINDOW_MICROS
                    d.state_code = DKR_STATE_AWAIT_DIGESTS;
                } else {
                    d.state_code = DKR_STATE_FAIL;
                }
            }
        } else if d.state_code == DKR_STATE_AWAIT_DIGESTS && st.now >= d.opening_deadline_micros {
            let n = d.new_nodes.len();
            let quorum = n - fault_bound(n);
            let votes = &d.new_holder_digests;
            if let Some(winner) = votes.iter().find(|x| !x.is_empty() && votes.iter().filter(|y| y == x).count() >= quorum) {
                d.agreed_digest = winner.clone();
                d.state_code = DKR_STATE_DONE;
            } else {
                d.state_code = DKR_STATE_FAIL;
            }
        }
        st.dkrs.insert(*a, d);
        Ok(())
    }
}

pub struct FakeChain {
    world: Arc<FakeWorld>,
    me: Addr,
}

impl FakeChain {
    /// A transaction of this account: commits after the account's latency
    /// ([`FakeWorld::set_latency`]), by applying `f` to the chain state; logged then.
    async fn txn<T: Send>(&self, kind: TxnKind, target: Addr, f: impl FnOnce(&mut State) -> Result<T> + Send) -> Result<T> {
        let latency = self.world.latency.lock().unwrap().get(&self.me).copied().unwrap_or_default();
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }
        let r = {
            let mut st = self.world.st.lock().unwrap();
            st.txns += 1;
            f(&mut st)
        };
        let at = tokio::time::Instant::now();
        self.world.log.lock().unwrap().push(Txn { who: self.me, kind, target, ok: r.is_ok(), at });
        r
    }
}

#[async_trait::async_trait]
impl PqChain for FakeChain {
    fn me(&self) -> Addr {
        self.me
    }

    async fn now_micros(&self) -> Result<u64> {
        Ok(self.world.st.lock().unwrap().now)
    }

    async fn auth_key(&self, account: &Addr) -> Result<[u8; 32]> {
        self.world.st.lock().unwrap().auth.get(account).copied().ok_or_else(|| anyhow!("no account"))
    }

    async fn endpoint(&self, _worker: &Addr) -> Result<Option<String>> {
        Ok(None)
    }

    async fn find_share_key(&self, worker: &Addr, epoch_change: &Addr) -> Result<Option<pke_xwing::EncryptionKey>> {
        let st = self.world.st.lock().unwrap();
        Ok(st.keys.get(worker).and_then(|ks| ks.iter().find(|(e, _)| e == epoch_change)).map(|(_, k)| k.clone()))
    }

    async fn share_key(&self, worker: &Addr, epoch_change: &Addr) -> Result<pke_xwing::EncryptionKey> {
        self.find_share_key(worker, epoch_change).await?.ok_or_else(|| anyhow!("E_KEY_NOT_FOUND"))
    }

    async fn register_share_key(&self, epoch_change: &Addr, ek: &pke_xwing::EncryptionKey) -> Result<()> {
        self.txn(TxnKind::RegisterKey, self.me, |st| {
            let protected = st.protected.clone();
            let ks = st.keys.entry(self.me).or_default();
            ensure!(!ks.iter().any(|(e, _)| e == epoch_change), "E_ALREADY_REGISTERED");
            ks.push((*epoch_change, ek.clone()));
            // MAX_RETAINED_KEYS = 4: prune the oldest unprotected key, never the one just registered.
            while ks.len() > 4 {
                match ks.iter().position(|(e, _)| !protected.contains(e)) {
                    Some(i) if i != ks.len() - 1 => {
                        ks.remove(i);
                    }
                    _ => break,
                }
            }
            Ok(())
        })
        .await
    }

    async fn session_kind(&self, addr: &Addr) -> Result<SessionKind> {
        let st = self.world.st.lock().unwrap();
        Ok(if st.dkgs.contains_key(addr) {
            SessionKind::PqDkg
        } else if st.dkrs.contains_key(addr) {
            SessionKind::PqDkr
        } else {
            SessionKind::Other
        })
    }

    async fn epoch_change_subsessions(&self, ec: &Addr) -> Result<(Vec<Addr>, Vec<Addr>)> {
        let mut st = self.world.st.lock().unwrap();
        *st.reads.entry(*ec).or_default() += 1;
        let dkrs = st.dkrs.iter().filter(|(_, d)| d.epoch_change == *ec).map(|(s, _)| *s).collect();
        let dkgs = st.dkgs.iter().filter(|(_, g)| g.epoch_change == *ec).map(|(s, _)| *s).collect();
        Ok((dkrs, dkgs))
    }

    async fn epoch_change_needs_key(&self, _epoch_change: &Addr) -> Result<bool> {
        // Tests start the registration client only for a key holder.
        Ok(true)
    }

    async fn pq_dkg(&self, addr: &Addr) -> Result<PqDkgSession> {
        let mut st = self.world.st.lock().unwrap();
        *st.reads.entry(*addr).or_default() += 1;
        st.dkgs.get(addr).cloned().ok_or_else(|| anyhow!("no pq_dkg"))
    }

    async fn pq_dkr(&self, addr: &Addr) -> Result<PqDkrSession> {
        let mut st = self.world.st.lock().unwrap();
        *st.reads.entry(*addr).or_default() += 1;
        st.dkrs.get(addr).cloned().ok_or_else(|| anyhow!("no pq_dkr"))
    }

    async fn pq_vss(&self, addr: &Addr) -> Result<PqVssSession> {
        let mut st = self.world.st.lock().unwrap();
        *st.reads.entry(*addr).or_default() += 1;
        let v = st.vss.get(addr).ok_or_else(|| anyhow!("no pq_vss"))?;
        Ok(PqVssSession { addr: *addr, layout: v.layout, s: v.s.clone() })
    }

    async fn vss_num_z_uploaded(&self, vss: &Addr) -> Result<u64> {
        Ok(self.world.st.lock().unwrap().vss.get(vss).ok_or_else(|| anyhow!("no pq_vss"))?.z.len() as u64)
    }

    async fn vss_z(&self, vss: &Addr) -> Result<Vec<Vec<u64>>> {
        Ok(self.world.st.lock().unwrap().vss.get(vss).ok_or_else(|| anyhow!("no pq_vss"))?.z.clone())
    }

    async fn vss_reveal_progress(&self, vss: &Addr, position: u64) -> Result<u64> {
        let st = self.world.st.lock().unwrap();
        let v = st.vss.get(vss).ok_or_else(|| anyhow!("no pq_vss"))?;
        Ok(v.reveals.get(&position).map_or(0, |(_, e)| e.len() as u64))
    }

    async fn vss_revealed_opening(&self, vss: &Addr, position: u64) -> Result<Reveal> {
        let st = self.world.st.lock().unwrap();
        let v = st.vss.get(vss).ok_or_else(|| anyhow!("no pq_vss"))?;
        let (salt, elements) = v.reveals.get(&position).ok_or_else(|| anyhow!("not revealed"))?;
        Ok(Reveal { salt: *salt, elements: elements.clone() })
    }

    async fn touch_pq_dkg(&self, dkg: &Addr) -> Result<()> {
        self.txn(TxnKind::Touch, *dkg, |st| FakeWorld::dkg_touch(st, dkg)).await
    }

    async fn touch_pq_dkr(&self, dkr: &Addr) -> Result<()> {
        self.txn(TxnKind::Touch, *dkr, |st| FakeWorld::dkr_touch(st, dkr)).await
    }

    async fn vss_commit(&self, vss: &Addr, commitments: &[[u8; 32]], ct_digests: &[[u8; 32]], z_hash: &[u8; 32]) -> Result<()> {
        self.txn(TxnKind::Commit, *vss, |st| {
            let now = st.now;
            let v = st.vss_mut(vss)?;
            ensure!(v.s.dealer == self.me, "E_ONLY_DEALER_CAN_DO_THIS");
            ensure!(v.s.state_code == VSS_STATE_DEALER_COMMIT, "E_WRONG_STATE");
            let n = v.s.share_holders.len();
            ensure!(commitments.len() == n && ct_digests.len() == n, "E_INVALID_CONTRIBUTION");
            v.s.commitments = commitments.iter().map(|c| c.to_vec()).collect();
            v.s.ct_digests = ct_digests.iter().map(|c| c.to_vec()).collect();
            v.s.z_hash = z_hash.to_vec();
            v.s.challenge_seed = vec![0x5e; 32];
            v.s.state_code = VSS_STATE_RECIPIENT_ACK;
            v.s.deal_time_micros = now;
            Ok(())
        })
        .await
    }

    async fn vss_ack(&self, vss: &Addr, position: Option<u64>) -> Result<()> {
        self.txn(TxnKind::Ack, *vss, |st| {
            let me = self.me;
            let v = st.vss_mut(vss)?;
            ensure!(v.s.state_code == VSS_STATE_RECIPIENT_ACK, "E_WRONG_STATE");
            let p = match (position, v.layout) {
                (None, VssLayout::Dual { .. }) => bail!("E_POSITION_REQUIRED"),
                (None, _) => v.s.share_holders.iter().position(|h| *h == me).ok_or_else(|| anyhow!("E_RECIPIENT_NOT_FOUND"))?,
                (Some(p), _) => {
                    let p = p as usize;
                    ensure!(v.s.share_holders.get(p) == Some(&me), "E_RECIPIENT_NOT_FOUND");
                    p
                }
            };
            ensure!(v.s.recipient_keys[p].is_some(), "E_NO_KEY_PINNED");
            ensure!(!v.s.share_holder_acks[p], "E_ALREADY_ACKED");
            v.s.share_holder_acks[p] = true;
            if v.s.share_holder_acks.iter().all(|a| *a) {
                State::mark_success(v);
            }
            Ok(())
        })
        .await
    }

    async fn vss_upload_z(&self, vss: &Addr, element_start: u64, elements: &[Vec<u64>]) -> Result<()> {
        self.txn(TxnKind::UploadZ, *vss, |st| {
            let now = st.now;
            let v = st.vss_mut(vss)?;
            ensure!(v.s.dealer == self.me, "E_ONLY_DEALER_CAN_DO_THIS");
            if v.s.state_code == VSS_STATE_RECIPIENT_ACK {
                ensure!(now - v.s.deal_time_micros > ACK_WINDOW_MICROS, "E_TOO_EARLY_TO_REVEAL");
                let missing = |a: usize, b: usize| v.s.share_holder_acks[a..b].iter().filter(|x| !**x).count();
                match v.layout {
                    VssLayout::Single { n, .. } => ensure!(missing(0, n) <= fault_bound(n), "E_NOT_ENOUGH_ACKS"),
                    VssLayout::Dual { n_old, n_new, .. } => {
                        ensure!(missing(0, n_old) <= fault_bound(n_old), "E_NOT_ENOUGH_ACKS");
                        ensure!(missing(n_old, n_old + n_new) <= fault_bound(n_new), "E_NOT_ENOUGH_ACKS");
                    }
                }
                v.s.state_code = VSS_STATE_DEALER_REVEAL;
            }
            ensure!(v.s.state_code == VSS_STATE_DEALER_REVEAL, "E_WRONG_STATE");
            let z_len = v.layout.z_len();
            ensure!(
                element_start as usize == v.z.len()
                    && !elements.is_empty()
                    && elements.len() <= MAX_ELEMENTS_PER_TX
                    && element_start as usize + elements.len() <= z_len,
                "E_INVALID_Z_CHUNK"
            );
            v.z.extend(elements.iter().cloned());
            Ok(())
        })
        .await
    }

    async fn vss_reveal(&self, vss: &Addr, position: u64, element_start: u64, salt: &[u8], elements: &[Vec<u64>]) -> Result<()> {
        let backend = self.world.vss.clone();
        self.txn(TxnKind::Reveal, *vss, |st| {
            let v = st.vss_mut(vss)?;
            ensure!(v.s.dealer == self.me, "E_ONLY_DEALER_CAN_DO_THIS");
            ensure!(v.s.state_code == VSS_STATE_DEALER_REVEAL, "E_WRONG_STATE");
            ensure!(v.z.len() == v.layout.z_len(), "E_Z_NOT_UPLOADED");
            let p = position as usize;
            ensure!(p < v.s.share_holders.len(), "E_RECIPIENT_NOT_FOUND");
            ensure!(!v.s.share_holder_acks[p] && !v.s.reveal_verified[p], "E_NOTHING_TO_REVEAL");
            if element_start == 0 {
                ensure!(!v.reveals.contains_key(&position) && salt.len() == 32, "E_INVALID_REVEAL_CHUNK");
                v.reveals.insert(position, (salt.try_into().unwrap(), vec![]));
            } else {
                ensure!(salt.is_empty(), "E_INVALID_REVEAL_CHUNK");
            }
            let (_, got) = v.reveals.get_mut(&position).ok_or_else(|| anyhow!("E_INVALID_REVEAL_CHUNK"))?;
            ensure!(
                element_start as usize == got.len()
                    && !elements.is_empty()
                    && elements.len() <= MAX_ELEMENTS_PER_TX
                    && got.len() + elements.len() <= OPENING_ELEMENTS,
                "E_INVALID_REVEAL_CHUNK"
            );
            got.extend(elements.iter().cloned());
            if got.len() < OPENING_ELEMENTS {
                return Ok(());
            }
            let (salt, els) = v.reveals[&position].clone();
            let commitments: Vec<[u8; 32]> = v.s.commitments.iter().map(|c| c.as_slice().try_into().unwrap()).collect();
            let z_hash: [u8; 32] = v.s.z_hash.as_slice().try_into().unwrap();
            let params = VssParams { session: *vss, layout: v.layout };
            let ok = backend
                .share_from_reveal(
                    &params,
                    p,
                    &Reveal { salt, elements: els },
                    &v.z,
                    &CommitView { commitments: &commitments, z_hash: &z_hash },
                )
                .is_ok();
            if !ok {
                v.s.state_code = VSS_STATE_FAILED;
                return Ok(());
            }
            v.s.reveal_verified[p] = true;
            if (0..v.s.share_holders.len()).all(|k| v.s.share_holder_acks[k] || v.s.reveal_verified[k]) {
                State::mark_success(v);
            }
            Ok(())
        })
        .await
    }

    async fn dkr_post_digest(&self, dkr: &Addr, digest: &[u8; 32]) -> Result<()> {
        self.txn(TxnKind::Digest, *dkr, |st| {
            let d = st.dkrs.get_mut(dkr).ok_or_else(|| anyhow!("no pq_dkr"))?;
            ensure!(d.state_code == DKR_STATE_AWAIT_DIGESTS, "E_WRONG_STATE");
            ensure!(st.now < d.opening_deadline_micros, "E_OPENING_WINDOW_CLOSED");
            let k = d.new_nodes.iter().position(|a| *a == self.me).ok_or_else(|| anyhow!("E_NOT_A_NEW_HOLDER"))?;
            ensure!(d.new_holder_digests[k].is_empty(), "E_ALREADY_POSTED");
            d.new_holder_digests[k] = digest.to_vec();
            if d.new_holder_digests.iter().all(|v| v.as_slice() == digest) {
                d.agreed_digest = digest.to_vec();
                d.state_code = DKR_STATE_DONE;
            }
            Ok(())
        })
        .await
    }
}

/// Answers pulls from in-process nodes; offline nodes refuse everything.
#[derive(Default)]
pub struct FakeNet {
    nodes: Mutex<HashMap<Addr, Arc<dyn PqServe>>>,
    offline: Mutex<HashSet<Addr>>,
    served: Mutex<u64>,
    /// Every pull request sent (BCS), with its responder.
    requests: Mutex<Vec<(Addr, Vec<u8>)>>,
}

impl FakeNet {
    pub fn attach(&self, a: Addr, server: Arc<dyn PqServe>) {
        self.nodes.lock().unwrap().insert(a, server);
    }

    /// An offline node is unreachable (and the harness does not tick it).
    pub fn set_offline(&self, a: Addr, offline: bool) {
        let mut o = self.offline.lock().unwrap();
        if offline {
            o.insert(a);
        } else {
            o.remove(&a);
        }
    }

    /// Pulls answered with an item (remote only; a node's pulls from itself stay in-process).
    pub fn served(&self) -> u64 {
        *self.served.lock().unwrap()
    }

    pub fn requests(&self) -> Vec<(Addr, Vec<u8>)> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl PqTransport for FakeNet {
    async fn fetch(&self, from: &Addr, request: Vec<u8>) -> std::result::Result<Vec<u8>, FetchError> {
        self.requests.lock().unwrap().push((*from, request.clone()));
        if self.offline.lock().unwrap().contains(from) {
            return Err(FetchError::Retry("connection refused".into()));
        }
        let server = self.nodes.lock().unwrap().get(from).cloned().ok_or_else(|| FetchError::Retry("unknown host".into()))?;
        let body = server.serve(&request).await.map_err(ServeError::into_fetch_error)?;
        *self.served.lock().unwrap() += 1;
        Ok(body)
    }
}
