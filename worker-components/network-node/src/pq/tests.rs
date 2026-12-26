// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! In-process multi-node tests: several [`NodeContext`]s over the chain simulator, the in-process
//! pull transport and one `file://` state store each.
//!
//! Correctness is checked through the PRF itself: any t shares of a secret must reconstruct the
//! same Pilvi PRF value, and after a DKR any t' new shares must give the value the old shares
//! gave.

use super::chain::*;
use super::fake_chain::{FakeNet, FakeWorld, KeySet};
use super::keys::attempt_prefix;
use super::limits::ChainLimits;
use super::node::{Faults, NodeContext, PqConfig, Round, TouchPolicy};
use super::retention::{erase_unneeded, ShownEpochChanges, SnapshotGuard};
use super::transport::{RateLimit, RetryPolicy, ServeError};
use super::types::Addr;
use super::vss::{PilviVss, VssBackend};
use super::wire::{self, DealingMsg, MsgKind, OpeningMsg, SignedPullRequest, WIRE_VERSION};
use ace_state_store::PqState;
use ed25519_dalek::SigningKey;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use vss_common::{pke, pke_xwing};

mod concurrency;
mod epochs;
mod retention;

/// Simulated chain time per round. The fake chain does not charge time per transaction, so a
/// round can be long: with the `pq_vss` ACK window of 5 minutes and the dealing phase of 20
/// minutes, waiting out the window takes 11 rounds and the dealing phase 40.
const ROUND_MICROS: u64 = 30_000_000;

/// Rounds that cover a whole dealing phase (`DEALING_PHASE_MICROS`) plus the rest of a DKR.
const PHASE_ROUNDS: usize = (DEALING_PHASE_MICROS / ROUND_MICROS) as usize + 40;

fn backend() -> Arc<dyn VssBackend> {
    Arc::new(PilviVss)
}

struct TNode {
    sk: SigningKey,
    addr: Addr,
    dir: PathBuf,
    faults: Faults,
    serve_rate: RateLimit,
    /// `PqConfig::reveal_grace_micros` (0 unless a test sets it).
    grace: u64,
    node: Arc<NodeContext>,
}

/// The simulator runs faster than real time. Only the rate-limit test uses a real limit.
const UNLIMITED: RateLimit = RateLimit { burst: 1_000_000, per_sec: 1_000_000 };

struct Harness {
    world: Arc<FakeWorld>,
    net: Arc<FakeNet>,
    vss: Arc<dyn VssBackend>,
    nodes: Vec<TNode>,
    offline: HashSet<usize>,
    _tmp: tempfile::TempDir,
}

fn signing_key(i: usize) -> SigningKey {
    SigningKey::from_bytes(&[i as u8 + 1; 32])
}

impl Harness {
    async fn new(n: usize) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let vss = backend();
        let world = FakeWorld::new(vss.clone());
        let net = Arc::new(FakeNet::default());
        let mut h = Harness { world, net, vss, nodes: Vec::new(), offline: HashSet::new(), _tmp: tmp };
        for i in 0..n {
            let sk = signing_key(i);
            let addr = vss_common::compute_account_address(&sk.verifying_key());
            h.world.add_account(addr, &sk.verifying_key());
            let dir = h._tmp.path().join(format!("node{i}"));
            let node = h.open(&sk, addr, &dir, Faults::default(), UNLIMITED, 0).await;
            h.net.attach(addr, node.clone());
            h.nodes.push(TNode { sk, addr, dir, faults: Faults::default(), serve_rate: UNLIMITED, grace: 0, node });
        }
        h
    }

    async fn open(&self, sk: &SigningKey, addr: Addr, dir: &PathBuf, faults: Faults, serve_rate: RateLimit, grace: u64) -> Arc<NodeContext> {
        let raw = ace_state_store::open(&format!("file://{}", dir.display())).await.unwrap();
        let store = Arc::new(PqState::open(raw).await.unwrap());
        let cfg = PqConfig {
            touch: TouchPolicy::All,
            retry: RetryPolicy { initial: Duration::ZERO, max: Duration::ZERO },
            serve_rate,
            max_concurrent_serves: 64,
            reveal_grace_micros: grace,
            endpoint: format!("http://{}", hex::encode(&addr[..4])),
            dk_override: None,
            faults,
            max_pulls_per_peer: 1,
            chain_limits: ChainLimits::default(),
        };
        Arc::new(NodeContext::new(self.world.client(addr), store, self.vss.clone(), self.net.clone(), sk.clone(), cfg))
    }

    /// Drop node `i` (all in-memory state) and reopen it from its state store.
    async fn restart(&mut self, i: usize) {
        let (sk, addr, dir, faults, rate, grace) = {
            let n = &self.nodes[i];
            (n.sk.clone(), n.addr, n.dir.clone(), n.faults, n.serve_rate, n.grace)
        };
        let node = self.open(&sk, addr, &dir, faults, rate, grace).await;
        self.net.attach(addr, node.clone());
        self.nodes[i].node = node;
    }

    async fn set_faults(&mut self, i: usize, faults: Faults) {
        self.nodes[i].faults = faults;
        self.restart(i).await;
    }

    async fn set_serve_rate(&mut self, i: usize, rate: RateLimit) {
        self.nodes[i].serve_rate = rate;
        self.restart(i).await;
    }

    async fn set_reveal_grace(&mut self, i: usize, micros: u64) {
        self.nodes[i].grace = micros;
        self.restart(i).await;
    }

    /// A BCS pull request for `requester`, signed with `signer` (an impersonation if that is not
    /// the requester's key), addressed to node `responder`.
    fn pull_req(&self, signer: &SigningKey, requester: Addr, kind: MsgKind, session: Addr, pos: u64, responder: usize) -> Vec<u8> {
        wire::encode(&SignedPullRequest::signed(signer, kind, session, requester, pos, self.nodes[responder].addr))
    }

    fn set_offline(&mut self, i: usize) {
        self.offline.insert(i);
        self.net.set_offline(self.nodes[i].addr, true);
    }

    fn addrs(&self, who: &[usize]) -> Vec<Addr> {
        who.iter().map(|&i| self.nodes[i].addr).collect()
    }

    /// Give each online worker one step and wait for its children before advancing chain time.
    async fn round(&self, who: &[usize], view: &Round) {
        for &i in who {
            if !self.offline.contains(&i) {
                self.nodes[i].node.round(view).await;
            }
        }
        self.world.advance(ROUND_MICROS);
    }

    async fn share(&self, i: usize, keypair: &Addr, ec: &Addr) -> Option<(Addr, pilvi::Share)> {
        self.nodes[i].node.load_share(keypair, ec).await.unwrap()
    }
}

fn prf(shares: &[&pilvi::Share], x: &[u8]) -> [u8; 32] {
    let y = pilvi::hash_input(x);
    let parts: Vec<(u8, pilvi::Partial)> = shares.iter().map(|s| (s.index(), pilvi::par_eval(s, &y))).collect();
    *pilvi::reconstruct(&parts).unwrap().as_bytes()
}

/// The worker's PQ derive path over the `shares` of a committee of `n` (wire-formats §3.5): every
/// holder answers with its partial's wire bytes (`http_server` PqPrf flow), the client parses them
/// and robust-decodes with the committee's derived (t, f); returns `SHA3-256(KDF ‖ V ‖ x)`.
fn derive_via_worker(shares: &[pilvi::Share], n: usize, label: &[u8]) -> [u8; 32] {
    use crate::secrets::PqShareEntry;
    use crate::verify::{AptosContractId, ContractId, PqPrfRequestPayload};
    let th = pilvi::Threshold::for_committee(n).unwrap();
    let payload = PqPrfRequestPayload {
        keypair_id: [0x5a; 32],
        epoch_change: [0x07; 32],
        contract_id: ContractId::Aptos(AptosContractId {
            chain_id: 4,
            module_addr: [0x0c; 32],
            module_name: "app".to_string(),
        }),
        label: label.to_vec(),
        response_enc_key: pke::EncryptionKey::XWing(pke_xwing::keygen().0),
        proof: Vec::new(),
    };
    let mut responses = Vec::new();
    for s in shares {
        let share = pilvi::deserialize_share(&pilvi::serialize_share(s)).unwrap();
        let entry = PqShareEntry::new(share, crate::secret_usage::USAGE_PILVI_DPRF_13824_Q318);
        let wire = crate::http_server::pq_prf_partial_bytes(&payload, &entry);
        let (slot, partial) = pilvi::deserialize_partial(&wire).unwrap();
        assert_eq!(slot, s.index());
        responses.push((slot, partial));
    }
    let v = pilvi::robust_decode(&responses, n, th.t, th.f).unwrap();
    pilvi::derive_output(&v, &payload.derivation_input())
}

/// Every `t`-subset of consecutive shares (cyclically) gives the same PRF value; returns it.
fn consistent_prf(shares: &[pilvi::Share], t: usize) -> [u8; 32] {
    let x = b"ace-pq-node-test";
    let first = prf(&shares.iter().take(t).collect::<Vec<_>>(), x);
    for start in 1..shares.len() {
        let subset: Vec<&pilvi::Share> = (0..t).map(|j| &shares[(start + j) % shares.len()]).collect();
        assert_eq!(prf(&subset, x), first, "shares are inconsistent");
    }
    first
}

/// The AWAIT_KEYS phase of the transition attempt with epoch change `ec`: every (online) node
/// in `who` registers its key for `ec`.
async fn await_keys(h: &Harness, who: &[usize], ec: &Addr) {
    h.round(who, &Round { epoch_change: Some(*ec), sessions: vec![] }).await;
}

/// The epoch changes node `i` has registered a key with, in registration order.
async fn key_ids(h: &Harness, i: usize) -> Vec<Addr> {
    h.world.key_epoch_changes(&h.nodes[i].addr)
}

/// A new transition attempt (its simulated epoch-change session) and its AWAIT_KEYS phase: every
/// online node in `who` registers its key for it. Returns the epoch change.
async fn begin_attempt(h: &Harness, who: &[usize]) -> Addr {
    let ec = h.world.new_epoch_change();
    await_keys(h, who, &ec).await;
    ec
}

/// What the maintainer of every node in `who` does before it hands epoch change `ec` to the
/// node: store `version`, the ledger version of the snapshot that shows `ec`.
async fn learn(h: &Harness, who: &[usize], ec: &Addr, version: u64) {
    for &i in who {
        SnapshotGuard::default().record(h.nodes[i].node.store_for_testing(), ec, version).await.unwrap();
    }
}

/// [`begin_attempt`], with the attempt learned first ([`learn`]) from a snapshot at `version`.
async fn begin_attempt_at(h: &Harness, who: &[usize], version: u64) -> Addr {
    let ec = h.world.new_epoch_change();
    learn(h, who, &ec, version).await;
    await_keys(h, who, &ec).await;
    ec
}

/// A new transition attempt that runs a pq_dkg among `members`: AWAIT_KEYS among the online
/// members, the key set snapshot when it ends, then `pq_dkg::new_session` with it. Returns the
/// DKG session and the attempt's epoch change.
async fn start_dkg(h: &mut Harness, members: &[usize]) -> (Addr, Addr) {
    let ec = begin_attempt(h, members).await;
    let ks = h.world.key_set_snapshot(&ec, &h.addrs(members));
    (h.world.new_pq_dkg(h.addrs(members), &ks), ec)
}

/// [`start_dkg`], then run the DKG to DONE, restarting node `restart` before every round. Every
/// member ends with a share under the attempt's epoch change. Returns (DKG session, epoch change).
async fn run_dkg(h: &mut Harness, members: &[usize], restart: Option<usize>) -> (Addr, Addr) {
    let (g, ec) = start_dkg(h, members).await;
    let view = Round { epoch_change: Some(ec), sessions: vec![g] };
    for _ in 0..30 {
        if let Some(i) = restart {
            h.restart(i).await;
        }
        h.round(members, &view).await;
        let mut all = true;
        for &i in members {
            all &= h.share(i, &g, &ec).await.is_some_and(|(s, _)| s == g);
        }
        if all {
            assert_eq!(h.world.dkg(&g).state, DKG_STATE_DONE);
            return (g, ec);
        }
    }
    panic!("DKG did not finish: {:?}", h.world.dkg(&g));
}

/// The maintainer's erasure pass ([`erase_unneeded`]) on node `i`, for a snapshot at ledger
/// version `version` that shows `shown`, within the buffer window.
async fn erase_pass(h: &Harness, i: usize, shown: &ShownEpochChanges, version: u64) -> Vec<Addr> {
    let node = &h.nodes[i].node;
    erase_unneeded(node, node.store_for_testing(), shown, Some(version), false).await
}

/// A snapshot that shows only `current`.
fn current_is(ec: Addr) -> ShownEpochChanges {
    ShownEpochChanges { current: Some(ec), ..Default::default() }
}

/// Whether node `i`'s store holds anything of attempt `ec`: its epoch seed, a share or scratch
/// under it, or an `att/<ec>/` entry under any epoch change.
async fn holds_attempt(h: &Harness, i: usize, ec: &Addr) -> bool {
    let st = h.nodes[i].node.store_for_testing();
    st.epoch_changes().await.contains(ec) || !st.scratch_entries(&attempt_prefix(ec)).await.is_empty()
}

/// Bring node `i` back online.
fn set_online(h: &mut Harness, i: usize) {
    h.offline.remove(&i);
    h.net.set_offline(h.nodes[i].addr, false);
}

#[tokio::test]
async fn dkg_n4_with_restarts_and_rejected_dealing() {
    let mut h = Harness::new(4).await;
    let members = [0, 1, 2, 3];
    let (g, ec) = run_dkg(&mut h, &members, Some(1)).await;

    let mut shares = Vec::new();
    for i in members {
        let (from, s) = h.share(i, &g, &ec).await.unwrap();
        assert_eq!(from, g);
        assert_eq!(s.index() as usize, i);
        shares.push(s);
    }
    consistent_prf(&shares, 2);

    // Per-dealer contributions were erased once the share was persisted.
    let dkg = h.world.dkg(&g);
    assert!(dkg.qualified.iter().filter(|q| **q).count() >= 2);

    // A pulled dealing whose ciphertext does not match the on-chain digest, or that is for
    // another position, is rejected.
    let v = dkg.vss_sessions[0];
    let bogus = DealingMsg { version: WIRE_VERSION, vss_session: v, position: 2, ct: vec![1, 2, 3] };
    assert!(h.nodes[2].node.verify_dealing_for_testing(&v, 2, &wire::encode(&bogus)).await.is_err());
    let wrong_position = DealingMsg { version: WIRE_VERSION, vss_session: v, position: 3, ct: vec![1] };
    assert!(h.nodes[2].node.verify_dealing_for_testing(&v, 2, &wire::encode(&wrong_position)).await.is_err());
    assert!(h.nodes[2].node.verify_dealing_for_testing(&v, 2, b"garbage").await.is_err());
}

/// One registration (epoch key and endpoint) per transition attempt, with exactly the attempt's
/// epoch change; re-checking is idempotent; a key registered with one epoch change is not reused
/// for another, in whatever order they come; a holder registers once per attempt, so a node that
/// lost its seed cannot replace the key within the attempt but gets a fresh one for the next.
#[tokio::test]
async fn epoch_keys_are_per_attempt() {
    use super::chain::Registration;
    use super::keys::{ensure_attempt_key, KeyAction};
    async fn open_store(h: &Harness) -> PqState {
        let raw = ace_state_store::open(&format!("file://{}", h.nodes[0].dir.display())).await.unwrap();
        PqState::open(raw).await.unwrap()
    }
    let mut h = Harness::new(1).await;
    let chain = h.world.client(h.nodes[0].addr);
    let [ec1, ec2, ec3, ec4] = [(); 4].map(|_| h.world.new_epoch_change());
    let st = open_store(&h).await;
    const EP: &str = "http://n0";
    let registered = |epoch_change| KeyAction::Registered { epoch_change, fresh_seed: true };
    assert_eq!(ensure_attempt_key(chain.as_ref(), &st, &ec1, EP).await.unwrap(), registered(ec1));
    assert_eq!(ensure_attempt_key(chain.as_ref(), &st, &ec1, EP).await.unwrap(), KeyAction::Existing { epoch_change: ec1 });
    let regs = chain.registrations(&ec1).await.unwrap();
    assert_eq!(regs.len(), 1);
    assert_eq!(regs[0].1.as_ref().unwrap().endpoint, EP);
    // Each attempt pins exactly its own registrations: the key for ec1 is not reused.
    assert_eq!(ensure_attempt_key(chain.as_ref(), &st, &ec3, EP).await.unwrap(), registered(ec3));
    // Epoch changes have no order: ec2 still gets a key after ec3.
    assert_eq!(ensure_attempt_key(chain.as_ref(), &st, &ec2, EP).await.unwrap(), registered(ec2));
    let reg = Registration { pk: pke_xwing::keygen().0, endpoint: "http://x".into() };
    let again = chain.register(&ec2, &reg).await.unwrap_err();
    assert!(format!("{again:#}").contains("E_ALREADY_REGISTERED"), "{again:#}");
    drop(st);

    // The node's view drives the same logic (no new registration for ec3).
    h.restart(0).await;
    let txns = h.world.txns();
    h.round(&[0], &Round { epoch_change: Some(ec3), sessions: vec![] }).await;
    assert_eq!(h.world.txns(), txns);
    assert_eq!(key_ids(&h, 0).await, vec![ec1, ec3, ec2]);

    // Store lost after registering ec3 (seed lost mid-attempt): unusable for attempt ec3 (the node
    // sits it out), fresh key from a new seed for the next attempt (ec4).
    std::fs::remove_dir_all(&h.nodes[0].dir).unwrap();
    h.restart(0).await;
    let st = open_store(&h).await;
    assert_eq!(ensure_attempt_key(chain.as_ref(), &st, &ec3, EP).await.unwrap(), KeyAction::Unusable { epoch_change: ec3 });
    drop(st);
    h.round(&[0], &Round { epoch_change: Some(ec4), sessions: vec![] }).await;
    assert_eq!(key_ids(&h, 0).await, vec![ec1, ec3, ec2, ec4]);
    let st = open_store(&h).await;
    assert_eq!(ensure_attempt_key(chain.as_ref(), &st, &ec4, EP).await.unwrap(), KeyAction::Existing { epoch_change: ec4 });
}

/// BFT n = 4 (f = 1): one worker does not register in AWAIT_KEYS (offline), so every session
/// lists neither a key nor an endpoint for it: it gets no ciphertext, cannot ACK, its positions
/// are revealed (one per session, within f), and nobody can pull its own dealing, so its session
/// never completes and is cancelled when the dealing phase closes. It comes back right after the
/// snapshot and registers: too late, the sessions never list it. The DKG reaches DONE with the
/// other three dealers and the three live workers' shares are consistent.
#[tokio::test]
async fn dkg_n4_one_node_not_registering_is_revealed() {
    let mut h = Harness::new(4).await;
    let members = [0, 1, 2, 3];
    let live = [0, 1, 2];
    let stale = 3;
    h.set_offline(stale);
    let (g, ec) = start_dkg(&mut h, &members).await; // snapshot taken here
    set_online(&mut h, stale);
    assert!(key_ids(&h, stale).await.is_empty());
    let keyed = vec![true, true, true, false];
    let has_key = |infos: &[Option<HolderInfo>]| infos.iter().map(Option::is_some).collect::<Vec<_>>();
    assert_eq!(has_key(&h.world.dkg(&g).worker_infos), keyed);

    let view = Round { epoch_change: Some(ec), sessions: vec![g] };
    let mut done = false;
    for _ in 0..PHASE_ROUNDS {
        h.round(&members, &view).await;
        let mut all = true;
        for &i in &live {
            all &= h.share(i, &g, &ec).await.is_some_and(|(s, _)| s == g);
        }
        if all {
            done = true;
            break;
        }
    }
    let dkg = h.world.dkg(&g);
    assert!(done, "DKG did not finish: {dkg:?}");
    assert_eq!(dkg.qualified, vec![true, true, true, false]);
    assert_eq!(key_ids(&h, stale).await.last(), Some(&ec), "late key registered");
    for (j, v) in dkg.vss_sessions.iter().enumerate() {
        let infos = h.world.client(h.nodes[0].addr).pq_vss(v).await.unwrap().s.holder_infos;
        assert_eq!(has_key(&infos), keyed, "session {j}");
        let (state, acks, revealed) = h.world.vss_state(v);
        if state == VSS_STATE_SUCCESS {
            assert!(!acks[stale] && revealed[stale]);
        }
    }
    let (state, _, _) = h.world.vss_state(&dkg.vss_sessions[stale]);
    assert_eq!(state, VSS_STATE_CANCELLED, "nobody can pull the stale worker's dealing");
    let mut shares = Vec::new();
    for i in live {
        shares.push(h.share(i, &g, &ec).await.unwrap().1);
    }
    consistent_prf(&shares, 2);
}

#[derive(Clone, Copy, Debug)]
enum DkrFault {
    /// Old holder serves a wrong masked opening (correctly signed and encrypted).
    CorruptOpening(usize),
    /// Node registers its key in AWAIT_KEYS, then is offline for the whole DKR (no dealing, no
    /// ACKs, no openings) and returns after DONE: exercises the public reveal path, and Q_ρ
    /// freezing at the dealing phase's deadline (its own session stays open until then).
    Offline(usize),
    /// Node misses AWAIT_KEYS (its key is registered only after the key set snapshot), so no
    /// position of it has a pinned key: it deals but cannot ACK, its positions are
    /// revealed, it withholds its masked opening and sits the DKR out as a new holder.
    StaleKey(usize),
}

/// DKG among 0..4 (attempt ec1), then DKR 4 → 7 (0..7, attempt ec2) with one fault
/// (f = 1 for n = 4). Restarts node `restart` before every DKR round.
async fn dkr_4_to_7(fault: DkrFault, restart: usize, forge_checks: bool) {
    let mut h = Harness::new(7).await;
    let old = [0usize, 1, 2, 3];
    let all = [0usize, 1, 2, 3, 4, 5, 6];
    let (g, ec1) = run_dkg(&mut h, &old, None).await;
    let mut old_shares = Vec::new();
    for i in old {
        old_shares.push(h.share(i, &g, &ec1).await.unwrap().1);
    }
    let value = consistent_prf(&old_shares, 2);
    let derived = derive_via_worker(&old_shares, 4, b"derive-x");
    assert_ne!(derive_via_worker(&old_shares, 4, b"derive-x'"), derived, "another x, another output");

    // AWAIT_KEYS of attempt ec2: every node in cur ∪ nxt registers its key for ec2 (a stale node
    // misses it; the deadline path lets the attempt proceed without it).
    match fault {
        DkrFault::CorruptOpening(i) => h.set_faults(i, Faults { corrupt_openings: true, ..Default::default() }).await,
        DkrFault::Offline(_) => {}
        DkrFault::StaleKey(i) => h.set_offline(i),
    }
    let ec2 = begin_attempt(&h, &all).await;
    // AWAIT_KEYS ends: the key set is fixed now; a key registered later is never pinned.
    let ks = h.world.key_set_snapshot(&ec2, &h.addrs(&all));
    let d = h.world.new_pq_dkr(g, h.addrs(&all), &ks).unwrap();
    match fault {
        DkrFault::Offline(i) => {
            // Create every dual VSS session before it goes away.
            let c = h.world.client(h.nodes[0].addr);
            while h.world.dkr(&d).state_code == DKR_STATE_START_VSSS {
                c.touch_pq_dkr(&d).await.unwrap();
            }
            h.set_offline(i)
        }
        DkrFault::StaleKey(i) => set_online(&mut h, i),
        DkrFault::CorruptOpening(_) => {}
    }
    let view = Round { epoch_change: Some(ec2), sessions: vec![d] };
    // New holders expected to assemble a share during the DKR.
    let receivers: Vec<usize> = all
        .iter()
        .copied()
        .filter(|i| !h.offline.contains(i) && !matches!(fault, DkrFault::StaleKey(s) if s == *i))
        .collect();
    let mut forged = false;
    let mut done = false;
    for _ in 0..PHASE_ROUNDS {
        h.restart(restart).await;
        h.round(&all, &view).await;
        let s = h.world.dkr(&d);
        if forge_checks && !forged && s.frozen() {
            forged_openings_are_rejected(&h, &d).await;
            forged = true;
        }
        let mut have = true;
        for &i in &receivers {
            have &= h.share(i, &g, &ec2).await.is_some_and(|(from, _)| from == d);
        }
        if s.state_code == DKR_STATE_DONE && have {
            done = true;
            break;
        }
    }
    let s = h.world.dkr(&d);
    assert!(done, "DKR did not finish: state {} q_rho {:?} digests {:?}", s.state_code, s.q_rho, s.new_holder_digests);
    // Q_ρ = every session that succeeded (at least n − f = 3), by dealer index.
    match fault {
        // A dealer the sessions list no endpoint for cannot be pulled from either.
        DkrFault::Offline(i) | DkrFault::StaleKey(i) => {
            let want: Vec<u64> = (0..4u64).filter(|j| *j != i as u64).collect();
            assert_eq!(s.q_rho, want, "frozen at the deadline without the unreachable dealer");
            let (state, _, _) = h.world.vss_state(&s.vss_sessions[i]);
            assert_eq!(state, VSS_STATE_CANCELLED, "the unreachable dealer's session was cancelled");
        }
        _ => assert_eq!(s.q_rho, vec![0, 1, 2, 3]),
    }
    assert!(!forge_checks || forged);
    // Every Q_rho session carries a key for every position, except a stale node's.
    for &j in &s.q_rho {
        let infos = h.world.client(h.nodes[0].addr).pq_vss(&s.vss_sessions[j as usize]).await.unwrap().s.holder_infos;
        for (p, info) in infos.iter().enumerate() {
            let node = if p < 4 { p } else { p - 4 };
            let stale = matches!(fault, DkrFault::StaleKey(s) if s == node);
            assert_eq!(info.is_some(), !stale, "session {j} position {p}");
        }
    }
    if let DkrFault::Offline(i) | DkrFault::StaleKey(i) = fault {
        // Its positions were revealed publicly in the Q_rho sessions.
        for &j in &s.q_rho {
            let (_, acks, revealed) = h.world.vss_state(&s.vss_sessions[j as usize]);
            assert!(!acks[i] && revealed[i] && !acks[4 + i] && revealed[4 + i]);
        }
    }
    if let DkrFault::StaleKey(i) = fault {
        // It registered its key late (never pinned), withheld its masked opening (its a_j(β_i)
        // are public) and sat the DKR out as a new holder: no digest, no new share.
        assert_eq!(key_ids(&h, i).await.last(), Some(&ec2));
        assert!(s.new_holder_digests[i].is_empty());
        assert!(h.share(i, &g, &ec2).await.is_none());
    }
    if let DkrFault::Offline(i) = fault {
        assert!(!s.q_rho.contains(&(i as u64)), "an offline dealer cannot be in Q_rho");
        // Public reveals do not reopen an already closed opening window.
        set_online(&mut h, i);
        h.round(&[i], &view).await;
        assert!(h.share(i, &g, &ec2).await.is_none());
    }
    if matches!(fault, DkrFault::CorruptOpening(_)) {
        let c = h.world.client(h.nodes[0].addr);
        assert!(c.now_micros().await.unwrap() < s.opening_deadline_micros);
        assert!(s.new_holder_digests.iter().all(|vote| *vote == s.agreed_digest));
        // Even before the deadline, unanimity closes the serving path.
        let n = &h.nodes[6];
        let req = h.pull_req(&n.sk, n.addr, MsgKind::Opening, d, 6, 0);
        assert!(matches!(h.nodes[0].node.serve(&req).await, Err(ServeError::Gone(_))));
    }

    let mut new_shares = Vec::new();
    for &k in &receivers {
        let (from, sh) = h.share(k, &g, &ec2).await.unwrap();
        assert_eq!(from, d);
        assert_eq!(sh.index() as usize, k);
        new_shares.push(sh);
    }
    // t' = 3 for n' = 7; the new shares give the same PRF value as the old ones.
    assert_eq!(consistent_prf(&new_shares, 3), value);
    // The derive path gives the same output from the available new holders as from the 4 old ones.
    assert_eq!(derive_via_worker(&new_shares, 7, b"derive-x"), derived);
    eprintln!(
        "DKG+DKR {fault:?} ({}): {} simulated txns, {} remote pulls served",
        h.vss.name(),
        h.world.txns(),
        h.net.served()
    );
}

#[tokio::test]
async fn dkr_4_to_7_one_corrupt_opening_with_restarts_and_forgeries() {
    dkr_4_to_7(DkrFault::CorruptOpening(3), 5, true).await;
}

/// Old holder 0 restarts before every round. It must be node 0, which ticks first: with node 2
/// offline, Q_rho needs every other dealer's session (n − f = 3), and a dealer serves its
/// dealing only after its first tick since the restart. A later node restarted every round would
/// be unreachable to the nodes that pull before it ticks, a second fault (f = 1).
#[tokio::test]
async fn dkr_4_to_7_one_offline_old_holder_reveal_path() {
    dkr_4_to_7(DkrFault::Offline(2), 0, false).await;
}

#[tokio::test]
async fn dkr_4_to_7_one_old_holder_without_fresh_key() {
    dkr_4_to_7(DkrFault::StaleKey(1), 5, false).await;
}

/// Forged masked openings to new holder 4 must be rejected (a malicious or impersonated
/// responder), whatever a pull returns.
async fn forged_openings_are_rejected(h: &Harness, d: &Addr) {
    let s = h.world.dkr(d);
    let target = &h.nodes[4];
    let k = 4u64;
    let v0 = h.world.client(target.addr).pq_vss(&s.vss_sessions[s.q_rho[0] as usize]).await.unwrap();
    let ek = v0.s.holder_infos[4 + k as usize].as_ref().expect("new holder 4 has a key").xwing_key().unwrap();
    // The recipient's key belongs to this DKR's attempt.
    let pinned = s.epoch_change;
    let fake_y = pilvi::serialize_masked_opening(&pilvi::DualPolynomial::from_seed(&[9; 32], 2, 1).unwrap().eval_old(0).unwrap());
    let ct = |i: u64| {
        bcs::to_bytes(&pke::Ciphertext::XWing(pke_xwing::encrypt(&ek, &fake_y, &wire::opening_ad(d, i, k)).unwrap())).unwrap()
    };
    let outsider = signing_key(99);
    let outsider_addr = vss_common::compute_account_address(&outsider.verifying_key());
    h.world.add_account(outsider_addr, &outsider.verifying_key());
    let node0 = &h.nodes[0];

    let cases: Vec<(&str, OpeningMsg)> = vec![
        // Outsider key, claiming to be old holder 0.
        ("impersonation", OpeningMsg::signed(&outsider, *d, node0.addr, 0, target.addr, k, pinned, ct(0))),
        // Outsider signing as itself.
        ("not an old holder", OpeningMsg::signed(&outsider, *d, outsider_addr, 0, target.addr, k, pinned, ct(0))),
        // Unsigned.
        ("unsigned", {
            let mut m = OpeningMsg::signed(&node0.sk, *d, node0.addr, 0, target.addr, k, pinned, ct(0));
            m.sig = vec![];
            m
        }),
        // Valid signature over a different ciphertext.
        ("tampered", {
            let mut m = OpeningMsg::signed(&node0.sk, *d, node0.addr, 0, target.addr, k, pinned, ct(0));
            m.ct = ct(0);
            m
        }),
        // Old holder 1 claiming slot 0.
        ("wrong slot", OpeningMsg::signed(&h.nodes[1].sk, *d, h.nodes[1].addr, 0, target.addr, k, pinned, ct(0))),
    ];
    for (what, m) in cases {
        let r = target.node.verify_opening_for_testing(d, 0, k as usize, &wire::encode(&m)).await;
        assert!(r.is_err(), "{what}: accepted");
    }
    // Garbage body.
    assert!(target.node.verify_opening_for_testing(d, 0, k as usize, b"garbage").await.is_err());
}

/// More than f nodes fail: n = 4 (f = 1), attempt 1's DKG stalls once nodes 2 and 3 crash after
/// AWAIT_KEYS (no dealer can reach the n - f ACKs needed to reveal; within its dealing phase it
/// just waits). The epoch change goes to FAILED and cancels the DKG. Every node erases the
/// attempt's material (its epoch seed and the dealings it received), and stops working on it.
/// Attempt ec2 (a new epoch change) with every node back reaches DONE.
#[tokio::test]
async fn dkg_more_than_f_failing_fails_then_retry_succeeds() {
    let mut h = Harness::new(4).await;
    let members = [0, 1, 2, 3];
    let ec1 = begin_attempt_at(&h, &members, 100).await;
    let ks = h.world.key_set_snapshot(&ec1, &h.addrs(&members));
    let g1 = h.world.new_pq_dkg(h.addrs(&members), &ks);
    h.set_offline(2);
    h.set_offline(3);
    let view1 = Round { epoch_change: Some(ec1), sessions: vec![g1] };
    for _ in 0..8 {
        h.round(&members, &view1).await;
    }
    assert_eq!(h.world.dkg(&g1).state, DKG_STATE_VSS_IN_PROGRESS, "stalled, not failed by itself");
    for i in [0, 1] {
        assert!(holds_attempt(&h, i, &ec1).await, "node {i} has material of attempt ec1");
        assert!(h.nodes[i].node.store_for_testing().get_epoch_seed(&ec1).await.unwrap().is_some());
    }

    // FAILED: the sub-sessions are cancelled; the network stays in the old epoch (no PQ epoch
    // yet). A pass on a snapshot that shows the attempt running keeps everything, and so does one
    // on a snapshot older than the one the nodes learned of it from (it does not show it at all).
    let none = ShownEpochChanges::default();
    let running = ShownEpochChanges { running: Some(ec1), ..Default::default() };
    assert!(erase_pass(&h, 0, &running, 110).await.is_empty());
    assert!(erase_pass(&h, 0, &none, 99).await.is_empty());
    h.world.fail_epoch_change(&[g1], &[]);
    assert_eq!(h.world.dkg(&g1).state, DKG_STATE_FAIL);
    // A snapshot that shows it FAILED (before the rollback) erases it.
    let failed = ShownEpochChanges { running: Some(ec1), running_failed: true, ..Default::default() };
    for i in [0, 1] {
        assert_eq!(erase_pass(&h, i, &failed, 120).await, vec![ec1]);
        assert!(!holds_attempt(&h, i, &ec1).await, "node {i} erased attempt ec1");
    }
    // The returning nodes erase too (their seed for ec1), on a snapshot after the rollback.
    set_online(&mut h, 2);
    set_online(&mut h, 3);
    for i in [2, 3] {
        assert!(holds_attempt(&h, i, &ec1).await);
        assert_eq!(erase_pass(&h, i, &none, 130).await, vec![ec1]);
        assert!(!holds_attempt(&h, i, &ec1).await);
    }
    // An erased attempt's sessions are not worked on again (nothing is re-created).
    h.round(&members, &Round { epoch_change: None, sessions: vec![g1] }).await;
    for i in members {
        assert!(!holds_attempt(&h, i, &ec1).await);
    }

    // Retry: attempt ec2, new keys; DONE.
    let ec2 = begin_attempt_at(&h, &members, 140).await;
    let ks = h.world.key_set_snapshot(&ec2, &h.addrs(&members));
    let g2 = h.world.new_pq_dkg(h.addrs(&members), &ks);
    let view2 = Round { epoch_change: Some(ec2), sessions: vec![g2] };
    let mut done = false;
    for _ in 0..30 {
        h.round(&members, &view2).await;
        let mut all = true;
        for &i in &members {
            all &= h.share(i, &g2, &ec2).await.is_some_and(|(s, _)| s == g2);
        }
        if all {
            done = true;
            break;
        }
    }
    assert!(done, "retry did not finish: {:?}", h.world.dkg(&g2));
    let mut shares = Vec::new();
    for i in members {
        shares.push(h.share(i, &g2, &ec2).await.unwrap().1);
    }
    consistent_prf(&shares, 2);
    // At DONE, ec2 becomes current: nothing of attempt ec2 is erased, whether the snapshot shows
    // it as current or is older than the one the nodes learned of it from.
    for i in members {
        assert!(erase_pass(&h, i, &current_is(ec2), 200).await.is_empty());
        assert!(erase_pass(&h, i, &none, 139).await.is_empty());
    }
}

/// DKR 4 → 4. Attempt ec2 stalls (old holders 2 and 3 crash after AWAIT_KEYS, more than f) and
/// goes to FAILED: every node erases the attempt's material, including what it keeps under the
/// old epoch change (its `dkr_seed` and the old-segment shares `a_j(β_i)`), while the old shares
/// stay. The retry (attempt ec3) reaches DONE and the new shares give the old PRF value.
#[tokio::test]
async fn dkr_4_to_4_failed_attempt_is_erased_then_retry_succeeds() {
    let mut h = Harness::new(4).await;
    let nodes = [0usize, 1, 2, 3];
    let (g, ec1) = run_dkg(&mut h, &nodes, None).await;
    let mut old_shares = Vec::new();
    for i in nodes {
        old_shares.push(h.share(i, &g, &ec1).await.unwrap().1);
    }
    let value = consistent_prf(&old_shares, 2);

    // Attempt ec2: DKR 4 → 4; old holders 2 and 3 crash once the dual sessions exist.
    let ec2 = begin_attempt_at(&h, &nodes, 300).await;
    let ks = h.world.key_set_snapshot(&ec2, &h.addrs(&nodes));
    let d2 = h.world.new_pq_dkr(g, h.addrs(&nodes), &ks).unwrap();
    assert!(h.world.dkr(&d2).old_infos.iter().chain(&h.world.dkr(&d2).new_infos).all(Option::is_some));
    let c = h.world.client(h.nodes[0].addr);
    while h.world.dkr(&d2).state_code == DKR_STATE_START_VSSS {
        c.touch_pq_dkr(&d2).await.unwrap();
    }
    h.set_offline(2);
    h.set_offline(3);
    let view2 = Round { epoch_change: Some(ec2), sessions: vec![d2] };
    for _ in 0..8 {
        h.round(&nodes, &view2).await;
    }
    assert!(!h.world.dkr(&d2).frozen(), "Q_rho cannot freeze with 2 of 4 old holders");
    for i in [0, 1] {
        let st = h.nodes[i].node.store_for_testing();
        let att = st.scratch_entries(&attempt_prefix(&ec2)).await;
        // It all lives under the old epoch change.
        assert!(att.iter().all(|(e, _)| *e == ec1), "{att:?}");
        assert!(att.iter().any(|(_, n)| n.ends_with("dkr-seed")), "node {i} has its dkr_seed");
        assert!(att.iter().any(|(_, n)| n.contains("/vss/")), "node {i} has old-segment shares");
        // A snapshot older than the one the node learned of ec2 from does not show it: kept.
        assert!(erase_pass(&h, i, &current_is(ec1), 299).await.is_empty());
    }

    h.world.fail_epoch_change(&[], &[d2]);
    assert_eq!(h.world.dkr(&d2).state_code, DKR_STATE_FAIL);
    set_online(&mut h, 2);
    set_online(&mut h, 3);
    // The snapshot after the rollback: current ec1 (the DKG's attempt), nothing running.
    for i in nodes {
        assert_eq!(erase_pass(&h, i, &current_is(ec1), 310).await, vec![ec2]);
        assert!(!holds_attempt(&h, i, &ec2).await, "node {i} erased attempt ec2");
        // Old shares are never erased before DONE.
        assert!(h.share(i, &g, &ec1).await.is_some_and(|(from, _)| from == g));
    }

    // Retry: attempt ec3, DKR 4 → 4 to DONE.
    let ec3 = begin_attempt(&h, &nodes).await;
    let ks = h.world.key_set_snapshot(&ec3, &h.addrs(&nodes));
    let d3 = h.world.new_pq_dkr(g, h.addrs(&nodes), &ks).unwrap();
    let view3 = Round { epoch_change: Some(ec3), sessions: vec![d3] };
    let mut done = false;
    for _ in 0..40 {
        h.round(&nodes, &view3).await;
        let mut have = true;
        for &i in &nodes {
            have &= h.share(i, &g, &ec3).await.is_some_and(|(from, _)| from == d3);
        }
        if h.world.dkr(&d3).state_code == DKR_STATE_DONE && have {
            done = true;
            break;
        }
    }
    assert!(done, "DKR retry did not finish: {:?}", h.world.dkr(&d3));
    let mut new_shares = Vec::new();
    for i in nodes {
        new_shares.push(h.share(i, &g, &ec3).await.unwrap().1);
    }
    assert_eq!(consistent_prf(&new_shares, 2), value);
}

/// Regression for the Q_ρ race (protocols.md §6.4). DKR 4 → 4 (f = 1) with one malicious old
/// holder M = 3:
/// - M does not serve its dealing to honest old holder H = 0, so H cannot ACK M's session, and
///   M reveals H's old-segment position as soon as the ACK window allows (no grace);
/// - M withholds its ACKs from the honest dealers, which therefore take the reveal path, after
///   their reveal grace (two rounds here; a grace shorter than a round would let them reveal
///   in the same round as M), and finish after M;
/// - M withholds its own masked opening.
///
/// Under the old rule (Q_ρ = the first t = 2 sessions to complete) M's session was always in
/// Q_ρ, H withheld its opening because its position was revealed in a Q_ρ session, and only
/// 2 < t + f = 3 openings remained: the DKR stalled, on every retry. Now Q_ρ is every session
/// that succeeded, and H serves because it ACKed at least f + 1 of them.
#[tokio::test]
async fn dkr_malicious_dealer_revealing_an_honest_holder_cannot_stall() {
    let mut h = Harness::new(4).await;
    let nodes = [0usize, 1, 2, 3];
    let honest = [0usize, 1, 2];
    let (m, victim) = (3usize, 0usize);
    let (g, ec1) = run_dkg(&mut h, &nodes, None).await;
    let mut old_shares = Vec::new();
    for i in nodes {
        old_shares.push(h.share(i, &g, &ec1).await.unwrap().1);
    }
    let value = consistent_prf(&old_shares, 2);

    for i in honest {
        h.set_reveal_grace(i, 2 * ROUND_MICROS).await;
    }
    h.set_faults(
        m,
        Faults {
            withhold_dealing_to: Some(victim),
            withhold_acks_from_others: true,
            withhold_openings: true,
            ..Default::default()
        },
    )
    .await;
    let ec2 = begin_attempt(&h, &nodes).await;
    let ks = h.world.key_set_snapshot(&ec2, &h.addrs(&nodes));
    let d = h.world.new_pq_dkr(g, h.addrs(&nodes), &ks).unwrap();
    let view = Round { epoch_change: Some(ec2), sessions: vec![d] };
    let mut done = false;
    for _ in 0..PHASE_ROUNDS {
        h.round(&nodes, &view).await;
        let mut have = true;
        for &i in &honest {
            have &= h.share(i, &g, &ec2).await.is_some_and(|(from, _)| from == d);
        }
        if h.world.dkr(&d).state_code == DKR_STATE_DONE && have {
            done = true;
            break;
        }
    }
    let s = h.world.dkr(&d);
    assert!(done, "DKR did not finish: state {} q_rho {:?} digests {:?}", s.state_code, s.q_rho, s.new_holder_digests);
    // Every session succeeded, M's included, and Q_ρ holds them all, by dealer index. It froze
    // as soon as no session was open, long before the dealing phase's deadline.
    assert_eq!(s.q_rho, vec![0, 1, 2, 3]);
    let now = h.world.client(h.nodes[0].addr).now_micros().await.unwrap();
    assert!(now < s.vss_start_micros + DEALING_PHASE_MICROS, "finished within the dealing phase");
    let (_, acks, revealed) = h.world.vss_state(&s.vss_sessions[m]);
    assert!(!acks[victim] && revealed[victim], "M revealed the victim's old position");
    for j in honest {
        let (_, acks, revealed) = h.world.vss_state(&s.vss_sessions[j]);
        assert!(!acks[m] && revealed[m] && !acks[4 + m] && revealed[4 + m], "session {j} revealed M's positions");
        assert!(acks[victim], "the victim ACKed honest session {j}");
    }
    // M withheld its opening, so decoding (t + f = 3 openings) used the victim's: it served
    // although its position was revealed in a Q_ρ session.
    let mut new_shares = Vec::new();
    for k in honest {
        new_shares.push(h.share(k, &g, &ec2).await.unwrap().1);
    }
    assert_eq!(consistent_prf(&new_shares, 2), value);
}

/// The VSS session of DKG `g` dealt by node `dealer`, if created yet.
async fn session_dealt_by(h: &Harness, g: &Addr, dealer: usize) -> Option<Addr> {
    let c = h.world.client(h.nodes[0].addr);
    for v in h.world.dkg(g).vss_sessions {
        if c.pq_vss(&v).await.unwrap().s.dealer == h.nodes[dealer].addr {
            return Some(v);
        }
    }
    None
}

/// The standalone recipient needs only what `pq-vss-recipient` is given: a session, an account,
/// the decryption key and a state store. Node 3 never ran a node of its own here; a `Recipient`
/// built from those four pulls its ciphertext from the dealer, verifies, stores and ACKs.
#[tokio::test]
async fn standalone_recipient_acks_from_the_session_alone() {
    use super::recipient::{vss_name, Recipient};
    let mut h = Harness::new(4).await;
    let members = [0, 1, 2, 3];
    let (g, ec) = start_dkg(&mut h, &members).await;
    h.set_offline(3);
    let view = Round { epoch_change: Some(ec), sessions: vec![g] };
    let mut dealt = None;
    for _ in 0..3 {
        h.round(&members, &view).await;
        if let Some(s) = session_dealt_by(&h, &g, 0).await {
            if h.world.vss_state(&s).0 == VSS_STATE_RECIPIENT_ACK {
                dealt = Some(s);
                break;
            }
        }
    }
    let v = dealt.expect("node 0 committed its dealing");
    // Node 3's key, from the seed its own node registered; nothing else of the node is used.
    let seed = h.nodes[3].node.store_for_testing().get_epoch_seed(&ec).await.unwrap().expect("seed");
    let dk = super::keys::share_keypair(&seed).1;
    let raw = ace_state_store::open(&format!("file://{}", h.nodes[3].dir.display())).await.unwrap();
    let store = Arc::new(PqState::open(raw).await.unwrap());
    let r = Recipient::new(h.world.client(h.nodes[3].addr), store.clone(), h.nodes[3].sk.clone(), dk, h.net.clone());
    for _ in 0..5 {
        if r.advance(&v).await.unwrap() {
            break;
        }
    }
    assert!(h.world.vss_state(&v).1[3], "position 3 ACKed");
    assert!(store.get_scratch(&v, &vss_name(&v, 3)).await.unwrap().is_some(), "the share is stored under the session");
}

/// Pull requests sent by node `requester` to node `responder` so far.
fn pulls(h: &Harness, requester: usize, responder: usize) -> usize {
    h.net
        .requests()
        .iter()
        .filter(|(to, b)| {
            *to == h.nodes[responder].addr
                && wire::decode_pull_request(b).is_ok_and(|(_, r)| r.request.requester == h.nodes[requester].addr)
        })
        .count()
}

fn outsider(h: &Harness) -> (SigningKey, Addr) {
    let sk = signing_key(99);
    let addr = vss_common::compute_account_address(&sk.verifying_key());
    h.world.add_account(addr, &sk.verifying_key());
    (sk, addr)
}

/// Serving rules (protocols.md §6.6): node 0 serves its ciphertext for position 3 only to the
/// holder of position 3, only on a request signed by that holder's account key and addressed to
/// node 0, and rate-limits per requester. After a restart it regenerates byte-identical
/// ciphertexts from its seed (it stores nothing extra).
#[tokio::test]
async fn pull_serving_rules_and_dealer_restart_serves_identical_bytes() {
    let mut h = Harness::new(4).await;
    let members = [0, 1, 2, 3];
    let (g, ec) = start_dkg(&mut h, &members).await;
    // Node 3 stops ticking: it never pulls or ACKs, so node 0's session stays in RECIPIENT_ACK
    // for the next rounds (the ACK window lasts 10 rounds).
    h.set_offline(3);
    let view = Round { epoch_change: Some(ec), sessions: vec![g] };
    let mut v = None;
    for _ in 0..3 {
        h.round(&members, &view).await;
        if let Some(s) = session_dealt_by(&h, &g, 0).await {
            if h.world.vss_state(&s).0 == VSS_STATE_RECIPIENT_ACK {
                v = Some(s);
                break;
            }
        }
    }
    let v = v.expect("node 0 committed its dealing");
    let (n1, n3) = (h.nodes[1].addr, h.nodes[3].addr);
    let (sk1, sk3) = (h.nodes[1].sk.clone(), h.nodes[3].sk.clone());
    let digest = h.world.client(n3).pq_vss(&v).await.unwrap().s.ct_digests[3].clone();

    let first = h.nodes[0].node.serve(&h.pull_req(&sk3, n3, MsgKind::Dealing, v, 3, 0)).await.unwrap();
    assert_eq!(wire::sha3(&wire::decode_dealing(&first).unwrap().ct).to_vec(), digest);
    h.nodes[3].node.note_sessions_for_testing(&ec, [v]);
    h.nodes[3].node.verify_dealing_for_testing(&v, 3, &first).await.unwrap();

    let (osk, oaddr) = outsider(&h);
    let unsigned = {
        let mut r = SignedPullRequest::signed(&sk3, MsgKind::Dealing, v, n3, 3, h.nodes[0].addr);
        r.sig = vec![];
        wire::encode(&r)
    };
    let forbidden = [
        ("unsigned", unsigned),
        ("impersonation: someone else's key", h.pull_req(&osk, n3, MsgKind::Dealing, v, 3, 0)),
        ("wrong position: node 1 asks for position 3", h.pull_req(&sk1, n1, MsgKind::Dealing, v, 3, 0)),
        ("non-member", h.pull_req(&osk, oaddr, MsgKind::Dealing, v, 3, 0)),
        ("non-member, any position", h.pull_req(&osk, oaddr, MsgKind::Dealing, v, 0, 0)),
    ];
    for (what, req) in forbidden {
        let r = h.nodes[0].node.serve(&req).await;
        assert!(matches!(r, Err(ServeError::Forbidden(_))), "{what}: {r:?}");
    }
    let rejected = [
        ("addressed to node 1", h.nodes[0].node.clone(), h.pull_req(&sk3, n3, MsgKind::Dealing, v, 3, 1)),
        ("node 1 is not the dealer", h.nodes[1].node.clone(), h.pull_req(&sk3, n3, MsgKind::Dealing, v, 3, 1)),
        ("garbage", h.nodes[0].node.clone(), b"garbage".to_vec()),
    ];
    for (what, node, req) in rejected {
        let r = node.serve(&req).await;
        assert!(matches!(r, Err(ServeError::Rejected(_))), "{what}: {r:?}");
    }

    // Restart node 0 with a tight per-requester limit (2 at once, no refill).
    h.set_serve_rate(0, RateLimit { burst: 2, per_sec: 0 }).await;
    let req3 = h.pull_req(&sk3, n3, MsgKind::Dealing, v, 3, 0);
    let r = h.nodes[0].node.serve(&req3).await;
    assert!(matches!(r, Err(ServeError::NotReady(_))), "before its first tick: {r:?}");
    h.round(&[0], &view).await;
    assert_eq!(h.world.vss_state(&v).0, VSS_STATE_RECIPIENT_ACK);
    let again = h.nodes[0].node.serve(&req3).await.unwrap();
    assert_eq!(again, first, "a restarted dealer serves byte-identical ciphertexts");
    let r = h.nodes[0].node.serve(&req3).await;
    assert!(matches!(r, Err(ServeError::RateLimited)), "{r:?}");
    assert!(h.nodes[0].node.serve(&h.pull_req(&sk1, n1, MsgKind::Dealing, v, 1, 0)).await.is_ok(), "own bucket");
}

/// A recipient that restarts mid-session (its in-memory pull state is lost) pulls what it is
/// still missing again and ACKs before the window closes, so nothing of it is revealed; what it
/// already stored is not pulled again.
#[tokio::test]
async fn recipient_restart_repulls_and_acks() {
    let mut h = Harness::new(4).await;
    let members = [0, 1, 2, 3];
    let (g, ec) = start_dkg(&mut h, &members).await;
    // Dealers 1 and 3 are unreachable for one round (they still tick): every pull from them fails.
    h.net.set_offline(h.nodes[1].addr, true);
    h.net.set_offline(h.nodes[3].addr, true);
    let view = Round { epoch_change: Some(ec), sessions: vec![g] };
    h.round(&members, &view).await;
    let v0 = session_dealt_by(&h, &g, 0).await.unwrap();
    assert!(h.world.vss_state(&v0).1[2], "node 2 pulled and ACKed node 0's dealing");
    assert!(pulls(&h, 2, 1) > 0, "node 2 tried node 1");
    let v1 = session_dealt_by(&h, &g, 1).await.unwrap();
    assert!(!h.world.vss_state(&v1).1[2]);

    h.restart(2).await;
    h.net.set_offline(h.nodes[1].addr, false);
    h.net.set_offline(h.nodes[3].addr, false);
    let (to0, to1) = (pulls(&h, 2, 0), pulls(&h, 2, 1));
    let mut done = false;
    for _ in 0..30 {
        h.round(&members, &view).await;
        let mut all = true;
        for &i in &members {
            all &= h.share(i, &g, &ec).await.is_some_and(|(s, _)| s == g);
        }
        if all {
            done = true;
            break;
        }
    }
    assert!(done, "DKG did not finish: {:?}", h.world.dkg(&g));
    assert!(pulls(&h, 2, 1) > to1, "node 2 pulled again after the restart");
    assert_eq!(pulls(&h, 2, 0), to0, "nothing stored is pulled again");
    assert!(h.world.vss_state(&v1).1[2], "node 2 re-pulled node 1's dealing and ACKed it");
    for v in h.world.dkg(&g).vss_sessions {
        assert!(!h.world.vss_state(&v).2[2], "nothing of node 2 was revealed");
    }
    let mut shares = Vec::new();
    for i in members {
        shares.push(h.share(i, &g, &ec).await.unwrap().1);
    }
    consistent_prf(&shares, 2);
}

/// A missed DKR cannot be recovered after the opening window. Retaining the
/// old share for requests does not authorize additional opening pulls.
#[tokio::test(start_paused = true)]
async fn opening_window_closes_before_touch_and_missed_holder_waits_for_next_dkr() {
    use super::node::epoch_change::{Client, Role};
    let mut h = Harness::new(5).await;
    let old = [0usize, 1, 2, 3];
    let all = [0usize, 1, 2, 3, 4];
    let late = 4usize;
    let (g, ec1) = run_dkg(&mut h, &old, None).await;
    let mut old_shares = Vec::new();
    for i in old {
        old_shares.push(h.share(i, &g, &ec1).await.unwrap().1);
    }
    let value = consistent_prf(&old_shares, 2);

    let ec2 = begin_attempt(&h, &all).await;
    let ks = h.world.key_set_snapshot(&ec2, &h.addrs(&all));
    let d = h.world.new_pq_dkr(g, h.addrs(&all), &ks).unwrap();
    h.set_offline(late);
    let view = Round { epoch_change: Some(ec2), sessions: vec![d] };
    for _ in 0..PHASE_ROUNDS {
        h.round(&all, &view).await;
        let snapshot = h.world.dkr(&d);
        if snapshot.new_holder_digests.iter().filter(|v| !v.is_empty()).count() == 4 {
            break;
        }
    }
    let snapshot = h.world.dkr(&d);
    assert_eq!(snapshot.state_code, DKR_STATE_AWAIT_DIGESTS);
    assert_eq!(snapshot.new_holder_digests.iter().filter(|v| !v.is_empty()).count(), 4);
    assert!(h.share(late, &g, &ec2).await.is_none());
    let c = h.world.client(h.nodes[late].addr);
    let now = c.now_micros().await.unwrap();
    assert!(now < snapshot.opening_deadline_micros);
    h.world.advance(snapshot.opening_deadline_micros - now - 1);

    // Opening pull rules at old holder 0.
    let (late_sk, late_addr) = (h.nodes[late].sk.clone(), h.nodes[late].addr);
    let (other_sk, other_addr) = (h.nodes[3].sk.clone(), h.nodes[3].addr);
    let (osk, oaddr) = outsider(&h);
    let ok = h.nodes[0].node.serve(&h.pull_req(&late_sk, late_addr, MsgKind::Opening, d, late as u64, 0)).await.unwrap();
    h.nodes[late].node.verify_opening_for_testing(&d, 0, late, &ok).await.unwrap();
    for (what, req) in [
        ("non-member", h.pull_req(&osk, oaddr, MsgKind::Opening, d, late as u64, 0)),
        ("another new holder's index", h.pull_req(&other_sk, other_addr, MsgKind::Opening, d, late as u64, 0)),
        ("impersonation", h.pull_req(&osk, late_addr, MsgKind::Opening, d, late as u64, 0)),
    ] {
        let r = h.nodes[0].node.serve(&req).await;
        assert!(matches!(r, Err(ServeError::Forbidden(_))), "{what}: {r:?}");
    }
    let r = h.nodes[late].node.serve(&h.pull_req(&other_sk, other_addr, MsgKind::Opening, d, 3, late)).await;
    assert!(matches!(r, Err(ServeError::Rejected(_))), "the joining node is not an old holder: {r:?}");

    // Let the live source prepare its opening and poll again. The fake ledger
    // stays one microsecond before the deadline while Tokio time advances.
    let baseline = h.world.session_reads(&d);
    let source = Client::start(h.nodes[0].node.clone(), ec2, Role::Source { register: false });
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(h.world.session_reads(&d) >= baseline + 2);
    assert_eq!(h.world.dkr(&d).state_code, DKR_STATE_AWAIT_DIGESTS);

    h.world.advance(1);
    let req = h.pull_req(&late_sk, late_addr, MsgKind::Opening, d, late as u64, 0);
    assert!(matches!(h.nodes[0].node.serve(&req).await, Err(ServeError::Gone(_))));
    assert!(c.dkr_post_digest(&d, &[0; 32]).await.is_err());
    assert_eq!(h.world.dkr(&d).state_code, DKR_STATE_AWAIT_DIGESTS);

    // The old side must still touch the expired session without another digest.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(h.world.dkr(&d).state_code, DKR_STATE_DONE);
    drop(source);
    assert!(h.share(0, &g, &ec1).await.is_some());
    assert!(matches!(h.nodes[0].node.serve(&req).await, Err(ServeError::Gone(_))));
    set_online(&mut h, late);
    h.restart(late).await;
    h.round(&[late], &view).await;
    assert_eq!(old.iter().map(|&i| pulls(&h, late, i)).sum::<usize>(), 0);
    assert!(h.share(late, &g, &ec2).await.is_none());

    // A new DKR can still give this member a share as a destination.
    let ec3 = begin_attempt(&h, &all).await;
    let keys = h.world.key_set_snapshot(&ec3, &h.addrs(&all));
    let next = h.world.new_pq_dkr(d, h.addrs(&all), &keys).unwrap();
    let next_view = Round { epoch_change: Some(ec3), sessions: vec![next] };
    for _ in 0..PHASE_ROUNDS {
        h.round(&all, &next_view).await;
        let state = h.world.dkr(&next);
        if state.state_code == DKR_STATE_DONE {
            break;
        }
        // Only the four nodes with shares can deal. Skip the idle wait for
        // the missing dealer once all four of their sessions have succeeded.
        if state.state_code == DKR_STATE_VSS_IN_PROGRESS
            && state.vss_sessions[..late].iter().all(|v| h.world.vss_state(v).0 == VSS_STATE_SUCCESS)
        {
            h.world.advance(DEALING_PHASE_MICROS);
        }
    }
    let s = h.world.dkr(&next);
    assert_eq!(s.state_code, DKR_STATE_DONE);
    assert!(!s.q_rho.contains(&(late as u64)));
    let mut shares = Vec::new();
    for i in all {
        let (from, share) = h.share(i, &g, &ec3).await.unwrap();
        assert_eq!(from, next);
        shares.push(share);
    }
    assert_eq!(consistent_prf(&shares, 2), value);
}
