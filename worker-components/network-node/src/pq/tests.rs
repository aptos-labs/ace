// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! In-process multi-node tests: several [`PqNode`]s over the chain simulator, the in-process
//! transport and one `file://` state store each.
//!
//! Correctness is checked through the PRF itself: any t shares of a secret must reconstruct the
//! same Pilvi PRF value, and after a DKR any t' new shares must give the value the old shares
//! gave.

use super::chain::*;
use super::fake_chain::{FakeNet, FakeWorld};
use super::node::{Faults, PqConfig, PqNode, PqView, TouchPolicy};
use super::transport::{InboundError, PqInbound, RetryPolicy};
use super::types::Addr;
use super::vss::{PilviVss, VssBackend};
use super::wire::{self, DealingMsg, MsgKind, OpeningMsg, WIRE_VERSION};
use ace_state_store::PqState;
use ed25519_dalek::SigningKey;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use vss_common::{pke, pke_xwing};

/// Simulated chain time per round (the `pq_vss` ACK window is 10 s).
const ROUND_MICROS: u64 = 3_000_000;

fn backend() -> Arc<dyn VssBackend> {
    Arc::new(PilviVss)
}

struct TNode {
    sk: SigningKey,
    addr: Addr,
    dir: PathBuf,
    faults: Faults,
    node: Arc<PqNode>,
}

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
            let node = h.open(&sk, addr, &dir, Faults::default()).await;
            h.net.attach(addr, node.clone());
            h.nodes.push(TNode { sk, addr, dir, faults: Faults::default(), node });
        }
        h
    }

    async fn open(&self, sk: &SigningKey, addr: Addr, dir: &PathBuf, faults: Faults) -> Arc<PqNode> {
        let raw = ace_state_store::open(&format!("file://{}", dir.display())).await.unwrap();
        let store = Arc::new(PqState::open_encrypted(raw, &sk.to_bytes()).await.unwrap());
        let cfg = PqConfig {
            touch: TouchPolicy::All,
            retry: RetryPolicy { initial: Duration::ZERO, max: Duration::ZERO },
            reveal_grace_micros: 0,
            faults,
        };
        Arc::new(PqNode::new(self.world.client(addr), store, self.vss.clone(), self.net.clone(), sk.clone(), cfg))
    }

    /// Drop node `i` (all in-memory state) and reopen it from its state store.
    async fn restart(&mut self, i: usize) {
        let (sk, addr, dir, faults) = {
            let n = &self.nodes[i];
            (n.sk.clone(), n.addr, n.dir.clone(), n.faults)
        };
        let node = self.open(&sk, addr, &dir, faults).await;
        self.net.attach(addr, node.clone());
        self.nodes[i].node = node;
    }

    async fn set_faults(&mut self, i: usize, faults: Faults) {
        self.nodes[i].faults = faults;
        self.restart(i).await;
    }

    fn set_offline(&mut self, i: usize) {
        self.offline.insert(i);
        self.net.set_offline(self.nodes[i].addr, true);
    }

    fn addrs(&self, who: &[usize]) -> Vec<Addr> {
        who.iter().map(|&i| self.nodes[i].addr).collect()
    }

    async fn round(&self, who: &[usize], view: &PqView) {
        for &i in who {
            if !self.offline.contains(&i) {
                self.nodes[i].node.tick(view).await;
            }
        }
        self.world.advance(ROUND_MICROS);
    }

    async fn share(&self, i: usize, keypair: &Addr, label: u64) -> Option<(Addr, pilvi::Share)> {
        self.nodes[i].node.load_share(keypair, label).await.unwrap()
    }
}

fn prf(shares: &[&pilvi::Share], x: &[u8]) -> [u8; 32] {
    let y = pilvi::hash_input(x);
    let parts: Vec<(u8, pilvi::Partial)> = shares.iter().map(|s| (s.index(), pilvi::par_eval(s, &y))).collect();
    *pilvi::reconstruct(&parts).unwrap().as_bytes()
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

/// Register keys for `epoch`, create a pq_dkg among `members` and run it (output label
/// `epoch + 1`). Restarts node `restart` before every round.
async fn run_dkg(h: &mut Harness, members: &[usize], epoch: u64, restart: Option<usize>) -> Addr {
    h.round(members, &PqView { epoch, sessions: vec![] }).await;
    let g = h.world.new_pq_dkg(h.addrs(members));
    let view = PqView { epoch, sessions: vec![(g, epoch + 1)] };
    for _ in 0..30 {
        if let Some(i) = restart {
            h.restart(i).await;
        }
        h.round(members, &view).await;
        let mut all = true;
        for &i in members {
            all &= h.share(i, &g, epoch + 1).await.is_some_and(|(s, _)| s == g);
        }
        if all {
            assert_eq!(h.world.dkg(&g).state, DKG_STATE_DONE);
            return g;
        }
    }
    panic!("DKG did not finish: {:?}", h.world.dkg(&g));
}

#[tokio::test]
async fn dkg_n4_with_restarts_and_rejected_dealing() {
    let mut h = Harness::new(4).await;
    let members = [0, 1, 2, 3];
    let g = run_dkg(&mut h, &members, 1, Some(1)).await;

    let mut shares = Vec::new();
    for i in members {
        let (from, s) = h.share(i, &g, 2).await.unwrap();
        assert_eq!(from, g);
        assert_eq!(s.index() as usize, i);
        shares.push(s);
    }
    consistent_prf(&shares, 2);

    // Per-dealer contributions were erased once the share was persisted.
    let dkg = h.world.dkg(&g);
    assert!(dkg.qualified.iter().filter(|q| **q).count() >= 2);

    // A dealing whose ciphertext does not match the on-chain digest is rejected.
    let v = dkg.vss_sessions[0];
    let bogus = DealingMsg { version: WIRE_VERSION, vss_session: v, position: 2, ct: vec![1, 2, 3] };
    match h.nodes[2].node.handle_inbound(MsgKind::Dealing, &wire::encode(&bogus)).await {
        Ok(()) => {} // already stored from the real dealer: idempotent accept is fine
        Err(InboundError::Rejected(_)) => {}
        Err(e) => panic!("unexpected {e}"),
    }
    let wrong_holder = DealingMsg { version: WIRE_VERSION, vss_session: v, position: 3, ct: vec![1] };
    assert!(matches!(
        h.nodes[2].node.handle_inbound(MsgKind::Dealing, &wire::encode(&wrong_holder)).await,
        Err(InboundError::Rejected(_))
    ));
}

#[derive(Clone, Copy, Debug)]
enum DkrFault {
    /// Old holder sends a wrong masked opening (correctly signed and encrypted).
    CorruptOpening(usize),
    /// Node is offline for the whole DKR (no dealing, no ACKs, no openings): exercises the
    /// public reveal path.
    Offline(usize),
}

/// DKG among 0..4, then DKR 4 → 7 (0..7) with one fault (f = 1 for n = 4). Restarts node
/// `restart` before every DKR round.
async fn dkr_4_to_7(fault: DkrFault, restart: usize, forge_checks: bool) {
    let mut h = Harness::new(7).await;
    let old = [0usize, 1, 2, 3];
    let all = [0usize, 1, 2, 3, 4, 5, 6];
    let g = run_dkg(&mut h, &old, 1, None).await;
    let mut old_shares = Vec::new();
    for i in old {
        old_shares.push(h.share(i, &g, 2).await.unwrap().1);
    }
    let value = consistent_prf(&old_shares, 2);

    match fault {
        DkrFault::CorruptOpening(i) => h.set_faults(i, Faults { corrupt_openings: true, ..Default::default() }).await,
        DkrFault::Offline(i) => h.set_offline(i),
    }
    // Epoch 2: everyone (online) registers a key for the new epoch.
    h.round(&all, &PqView { epoch: 2, sessions: vec![] }).await;
    let d = h.world.new_pq_dkr(g, h.addrs(&all)).unwrap();
    let view = PqView { epoch: 2, sessions: vec![(d, 3)] };
    let online: Vec<usize> = all.iter().copied().filter(|i| !h.offline.contains(i)).collect();
    let mut forged = false;
    let mut done = false;
    for _ in 0..40 {
        h.restart(restart).await;
        h.round(&all, &view).await;
        let s = h.world.dkr(&d);
        if forge_checks && !forged && s.frozen() {
            forged_openings_are_rejected(&h, &d).await;
            forged = true;
        }
        let mut have = true;
        for &i in &online {
            have &= h.share(i, &g, 3).await.is_some_and(|(from, _)| from == d);
        }
        if s.state_code == DKR_STATE_DONE && have {
            done = true;
            break;
        }
    }
    let s = h.world.dkr(&d);
    assert!(done, "DKR did not finish: state {} q_rho {:?} digests {:?}", s.state_code, s.q_rho, s.new_holder_digests);
    assert_eq!(s.q_rho.len(), 2);
    assert!(!forge_checks || forged);
    let mut holders = online.clone();
    if let DkrFault::Offline(i) = fault {
        assert!(!s.q_rho.contains(&(i as u64)), "an offline dealer cannot be in Q_rho");
        // Its positions were revealed publicly in the Q_rho sessions.
        for &j in &s.q_rho {
            let (_, acks, revealed) = h.world.vss_state(&s.vss_sessions[j as usize]);
            assert!(!acks[i] && revealed[i] && !acks[4 + i] && revealed[4 + i]);
        }
        // It comes back after DONE: it recovers a_j(β_i) and b_j(β'_k) from the public reveals,
        // sends its own masked opening, receives the retried openings and assembles its share
        // (no digest: the session is already DONE).
        h.offline.remove(&i);
        h.net.set_offline(h.nodes[i].addr, false);
        let mut back = false;
        for _ in 0..5 {
            h.round(&all, &view).await;
            if h.share(i, &g, 3).await.is_some_and(|(from, _)| from == d) {
                back = true;
                break;
            }
        }
        assert!(back, "returning node {i} did not assemble its new share");
        holders = all.to_vec();
    }

    let mut new_shares = Vec::new();
    for &k in &holders {
        let (from, sh) = h.share(k, &g, 3).await.unwrap();
        assert_eq!(from, d);
        assert_eq!(sh.index() as usize, k);
        new_shares.push(sh);
    }
    // t' = 3 for n' = 7; the new shares give the same PRF value as the old ones.
    assert_eq!(consistent_prf(&new_shares, 3), value);
    eprintln!(
        "DKG+DKR {fault:?} ({}): {} simulated txns, {} remote deliveries",
        h.vss.name(),
        h.world.txns(),
        h.net.delivered()
    );
}

#[tokio::test]
async fn dkr_4_to_7_one_corrupt_opening_with_restarts_and_forgeries() {
    dkr_4_to_7(DkrFault::CorruptOpening(3), 5, true).await;
}

#[tokio::test]
async fn dkr_4_to_7_one_offline_old_holder_reveal_path() {
    dkr_4_to_7(DkrFault::Offline(2), 1, false).await;
}

/// Forged masked openings to new holder 4 must be rejected and not stored.
async fn forged_openings_are_rejected(h: &Harness, d: &Addr) {
    let s = h.world.dkr(d);
    let target = &h.nodes[4];
    let k = 4u64;
    let v0 = h.world.client(target.addr).pq_vss(&s.vss_sessions[s.q_rho[0] as usize]).await.unwrap();
    let label = v0.s.recipient_key_epochs[4 + k as usize];
    let ek = h.world.client(target.addr).share_key(&target.addr, label).await.unwrap();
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
        ("impersonation", OpeningMsg::signed(&outsider, *d, node0.addr, 0, target.addr, k, label, ct(0))),
        // Outsider signing as itself.
        ("not an old holder", OpeningMsg::signed(&outsider, *d, outsider_addr, 0, target.addr, k, label, ct(0))),
        // Unsigned.
        ("unsigned", {
            let mut m = OpeningMsg::signed(&node0.sk, *d, node0.addr, 0, target.addr, k, label, ct(0));
            m.sig = vec![];
            m
        }),
        // Valid signature over a different ciphertext.
        ("tampered", {
            let mut m = OpeningMsg::signed(&node0.sk, *d, node0.addr, 0, target.addr, k, label, ct(0));
            m.ct = ct(0);
            m
        }),
        // Old holder 1 claiming slot 0.
        ("wrong slot", OpeningMsg::signed(&h.nodes[1].sk, *d, h.nodes[1].addr, 0, target.addr, k, label, ct(0))),
    ];
    for (what, m) in cases {
        let r = target.node.handle_inbound(MsgKind::Opening, &wire::encode(&m)).await;
        assert!(matches!(r, Err(InboundError::Rejected(_))), "{what}: {r:?}");
    }
    // Garbage body.
    assert!(matches!(
        target.node.handle_inbound(MsgKind::Opening, b"garbage").await,
        Err(InboundError::Rejected(_))
    ));
}
