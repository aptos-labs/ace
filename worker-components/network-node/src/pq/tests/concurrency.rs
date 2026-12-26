// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! A node works on all its sessions at once. These tests give one node's
//! transactions a commit latency on the fake chain and check when they commit. Tokio time is
//! paused, so the latency costs no wall-clock time and the timings are exact.

use super::super::fake_chain::{Txn, TxnKind};
use super::super::vss::OPENING_ELEMENTS;
use super::super::node::epoch_change::{Client, Role};
use super::*;
use tokio::time::Instant;

/// How long each transaction of the slow node takes to commit.
const LATENCY: Duration = Duration::from_secs(2);

/// The view of the attempt with epoch change `ec` running `sessions`.
fn view(ec: &Addr, sessions: &[Addr]) -> Round {
    Round { epoch_change: Some(*ec), sessions: sessions.to_vec() }
}

/// A `pq_dkg` among `who` with key set `ks`, all its VSS sessions created.
fn dkg(h: &Harness, who: &[usize], ks: &KeySet) -> Addr {
    let g = h.world.new_pq_dkg(h.addrs(who), ks);
    h.world.start_dealing_phase(&g);
    g
}

/// Committed transactions of `kind` sent by node `i` to one of `targets`.
fn committed(h: &Harness, i: usize, kind: TxnKind, targets: &[Addr]) -> Vec<Txn> {
    let me = h.nodes[i].addr;
    h.world.txn_log().into_iter().filter(|t| t.who == me && t.kind == kind && t.ok && targets.contains(&t.target)).collect()
}

/// The VSS sessions of each DKG in `gs` dealt by the nodes in `dealers`.
async fn dealt_by(h: &Harness, gs: &[Addr], dealers: &[usize]) -> Vec<Addr> {
    let mut out = Vec::new();
    for g in gs {
        for &d in dealers {
            out.push(session_dealt_by(h, g, d).await.unwrap());
        }
    }
    out
}

/// Assert every transaction in `txns` committed within `bound` of `since`.
fn all_within(txns: &[Txn], since: Instant, bound: Duration, what: &str) {
    for t in txns {
        let took = t.at - since;
        assert!(took <= bound, "{what}: a transaction committed {took:?} after the session became available (bound {bound:?})");
    }
}

/// K PQ secrets in one transition (K DKGs at n = 4): nodes 0-2 have dealt. Node 3, whose
/// transactions each take LATENCY to commit, then joins the epoch change: its 3 ACKs per secret all commit
/// within 2 × LATENCY of startup. A worker that sends them one after another needs 3K × LATENCY
/// for the ACKs alone.
#[tokio::test(start_paused = true)]
async fn acks_of_all_sessions_commit_together() {
    const K: usize = 3;
    let all = [0, 1, 2, 3];
    let h = Harness::new(4).await;
    let ec = begin_attempt(&h, &all).await;
    let ks = h.world.key_set_snapshot(&ec, &h.addrs(&all));
    let gs: Vec<Addr> = (0..K).map(|_| dkg(&h, &all, &ks)).collect();
    h.round(&[0, 1, 2], &view(&ec, &gs)).await;

    h.world.set_latency(h.nodes[3].addr, LATENCY);
    let start = Instant::now();
    let _client = Client::start(h.nodes[3].node.clone(), ec, Role::Incoming);
    tokio::time::sleep(3 * LATENCY).await;

    let others = dealt_by(&h, &gs, &[0, 1, 2]).await;
    let acks = committed(&h, 3, TxnKind::Ack, &others);
    assert_eq!(acks.len(), 3 * K, "node 3 ACKs every session dealt by another node, once");
    all_within(&acks, start, 2 * LATENCY, "ACK");
}

/// Node 0 deals in three DKGs. In g1 node 3 (offline) did not ACK, so once the ACK window has
/// passed node 0 takes the reveal path there: z, then the opening, 12 transactions one after
/// another. Meanwhile it ACKs in g2 at once, and in g3, which appears while the reveal path
/// runs, at once too. The reveal path is not started a second time by repeated discovery (that
/// would send chunks twice, and the chain would reject one of each).
#[tokio::test(start_paused = true)]
async fn reveal_path_does_not_hold_up_acks() {
    let all = [0, 1, 2, 3];
    let mut h = Harness::new(4).await;
    let ec = begin_attempt(&h, &all).await;
    h.set_offline(3);
    let ks = h.world.key_set_snapshot(&ec, &h.addrs(&all));
    let g1 = dkg(&h, &all, &ks);
    h.round(&[0, 1, 2], &view(&ec, &[g1])).await;
    h.round(&[0, 1, 2], &view(&ec, &[g1])).await;
    let s1 = session_dealt_by(&h, &g1, 0).await.unwrap();
    assert_eq!(h.world.vss_state(&s1).1, vec![true, true, true, false]);
    h.world.advance(ACK_WINDOW_MICROS + 1);
    let g2 = dkg(&h, &all, &ks);
    h.round(&[1, 2], &view(&ec, &[g2])).await;

    h.world.set_latency(h.nodes[0].addr, LATENCY);
    let t0 = Instant::now();
    let _client = Client::start(h.nodes[0].node.clone(), ec, Role::Incoming);
    tokio::time::sleep(2 * LATENCY).await;
    let g3 = dkg(&h, &all, &ks);
    h.round(&[1, 2], &view(&ec, &[g3])).await;
    let t1 = Instant::now();
    // No explicit notification. The live client must discover g3 itself.
    tokio::time::timeout(20 * LATENCY, async {
        while h.world.vss_state(&s1).0 != VSS_STATE_SUCCESS {
            tokio::time::sleep(LATENCY).await;
        }
    }).await.expect("reveal did not finish");

    let acks2 = committed(&h, 0, TxnKind::Ack, &dealt_by(&h, &[g2], &[1, 2]).await);
    let acks3 = committed(&h, 0, TxnKind::Ack, &dealt_by(&h, &[g3], &[1, 2]).await);
    assert_eq!((acks2.len(), acks3.len()), (2, 2));
    all_within(&acks2, t0, 2 * LATENCY, "ACK in g2");
    all_within(&acks3, t1, 2 * LATENCY, "ACK in g3");

    let mut reveal = committed(&h, 0, TxnKind::UploadZ, &[s1]);
    reveal.extend(committed(&h, 0, TxnKind::Reveal, &[s1]));
    assert_eq!(reveal.len(), 1 + OPENING_ELEMENTS.div_ceil(MAX_ELEMENTS_PER_TX), "z in one chunk, the opening in 11");
    let reveal_done = reveal.iter().map(|t| t.at).max().unwrap();
    assert!(acks3.iter().all(|a| a.at < reveal_done), "g3's ACKs committed while the reveal path ran");
    let failed: Vec<Txn> = h.world.txn_log().into_iter().filter(|t| t.who == h.nodes[0].addr && !t.ok).collect();
    assert!(failed.is_empty(), "node 0 sent a transaction the chain rejected (work done twice?): {failed:?}");
    assert_eq!(h.world.vss_state(&s1).0, VSS_STATE_SUCCESS);
}
