// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Membership and protocol progress through the actual epoch client loops.

use super::super::epoch_cli::Clients;
use super::super::maintainer::{NetworkObservation, RunningEpochChange};
use super::*;

fn transition(cur_nodes: Vec<Addr>, nxt_nodes: Vec<Addr>, current: Option<Addr>, session: Addr) -> NetworkObservation {
    NetworkObservation {
        epoch: 10,
        ledger_version: Some(100),
        cur_nodes,
        epoch_change: Some(RunningEpochChange { session, nxt_nodes, requires_pq_keys: true, failed: false }),
        pq_current: current,
        pq_previous: None,
        pq_secret_sessions: vec![],
        pq_secrets: vec![],
    }
}

/// A worker joining for the first time starts its client before promotion.
#[tokio::test]
async fn incoming_client_registers_attempt_key_on_first_view() {
    let h = Harness::new(1).await;
    let ec = h.world.new_epoch_change();
    let mut clients = Clients::default();
    let node = &h.nodes[0].node;
    let obs = transition(vec![], vec![node.me()], None, ec);
    clients.reconcile(node, &obs);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while key_ids(&h, 0).await.is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "attempt key not registered");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(key_ids(&h, 0).await, vec![ec]);
    assert!(h.nodes[0].node.store_for_testing().get_epoch_seed(&ec).await.unwrap().is_some());
}

/// Watch channel identity distinguishes a surviving client from a restart.
#[tokio::test]
async fn overlap_retry_promotion_and_departure() {
    let h = Harness::new(1).await;
    let node = &h.nodes[0].node;
    let mut clients = Clients::default();
    let mut obs = transition(vec![node.me()], vec![node.me()], None, h.world.new_epoch_change());
    let reconcile = |clients: &mut Clients, obs: &NetworkObservation| {
        clients.reconcile(node, obs);
    };

    reconcile(&mut clients, &obs);
    let old = clients.observe(10).unwrap();
    let candidate = clients.observe(11).unwrap();
    reconcile(&mut clients, &obs);
    assert!(old.same_channel(&clients.observe(10).unwrap()));
    assert!(candidate.same_channel(&clients.observe(11).unwrap()));
    assert!(!candidate.has_changed().unwrap(), "identical snapshot woke the client");

    // A node can miss FAILED and first see the replacement attempt.
    obs.epoch_change.as_mut().unwrap().session = h.world.new_epoch_change();
    reconcile(&mut clients, &obs);
    assert!(candidate.has_changed().is_err());
    let candidate = clients.observe(11).unwrap();
    obs.epoch_change.as_mut().unwrap().failed = true;
    reconcile(&mut clients, &obs);
    assert!(candidate.has_changed().is_err(), "failed client still running");
    assert!(old.same_channel(&clients.observe(10).unwrap()));

    let retry = h.world.new_epoch_change();
    obs = transition(vec![node.me()], vec![node.me()], None, retry);
    reconcile(&mut clients, &obs);
    let next = clients.observe(11).unwrap();
    assert!(!next.same_channel(&candidate));
    assert!(old.same_channel(&clients.observe(10).unwrap()));

    obs.epoch = 11;
    obs.pq_current = Some(retry);
    obs.epoch_change = None;
    reconcile(&mut clients, &obs);
    assert!(old.has_changed().is_err());
    assert!(next.same_channel(&clients.observe(11).unwrap()));

    obs.epoch = 12;
    obs.cur_nodes.clear();
    reconcile(&mut clients, &obs);
    assert!(next.has_changed().is_err());
    assert!(clients.observe(12).is_none());
}

/// An epoch can change membership without requiring any PQ keys. The
/// epoch number still advances, but network::State.epoch_change is zero.
#[tokio::test(start_paused = true)]
async fn keyless_transition_promotes_without_starting_protocols() {
    let h = Harness::new(1).await;
    let node = &h.nodes[0].node;
    let mut clients = Clients::default();
    let ec = h.world.new_epoch_change();
    let mut obs = transition(vec![], vec![node.me()], None, ec);
    obs.epoch_change.as_mut().unwrap().requires_pq_keys = false;
    clients.reconcile(node, &obs);
    let candidate = clients.observe(11).unwrap();
    tokio::time::sleep(Duration::from_secs(6)).await;

    obs.epoch = 11;
    obs.cur_nodes.push(node.me());
    obs.epoch_change = None;
    clients.reconcile(node, &obs);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(candidate.same_channel(&clients.observe(11).unwrap()));
    assert_eq!(h.world.session_reads(&ec), 0);
    assert!(h.world.txn_log().is_empty());
    assert!(key_ids(&h, 0).await.is_empty());
}

/// Old-only, returning and new-only workers must each send one registration.
/// Count failed transactions too, since two competing clients could race and
/// still leave only one key on chain.
#[tokio::test(start_paused = true)]
async fn one_registration_per_worker_including_overlapping_membership() {
    use super::super::fake_chain::TxnKind;
    let h = Harness::new(3).await;
    let ec = h.world.new_epoch_change();
    let obs = transition(h.addrs(&[0, 1]), h.addrs(&[1, 2]), None, ec);
    let mut clients: Vec<Clients> = h.nodes.iter().map(|_| Clients::default()).collect();
    for (node, client) in h.nodes.iter().zip(&mut clients) {
        h.world.set_latency(node.addr, Duration::from_secs(3));
        client.reconcile(&node.node, &obs);
    }
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        for (node, client) in h.nodes.iter().zip(&mut clients) {
            client.reconcile(&node.node, &obs);
        }
    }
    let txns = h.world.txn_log();
    for n in &h.nodes {
        assert_eq!(h.world.key_epoch_changes(&n.addr), vec![ec]);
        assert_eq!(txns.iter().filter(|t| t.who == n.addr && t.kind == TxnKind::RegisterKey).count(), 1);
    }
}

/// Exercise both clients, including self-pulls, with a member leaving,
/// one joining and three returning at different committee positions.
#[tokio::test(start_paused = true)]
async fn overlapping_clients_reshare_into_a_rotated_committee() {
    let mut h = Harness::new(5).await;
    let old = [0, 1, 2, 3];
    let new = [1, 2, 3, 4];
    let (g, ec) = run_dkg(&mut h, &old, None).await;
    let mut before = Vec::new();
    for i in old {
        before.push(h.share(i, &g, &ec).await.unwrap().1);
    }
    let attempt = h.world.new_epoch_change();
    let mut obs = transition(h.addrs(&old), h.addrs(&new), Some(ec), attempt);
    obs.pq_secret_sessions.push(g);
    let mut clients: Vec<Clients> = h.nodes.iter().map(|_| Clients::default()).collect();
    for (i, client) in clients.iter_mut().enumerate() {
        client.reconcile(&h.nodes[i].node, &obs);
        assert_eq!(client.observe(10).is_some(), old.contains(&i));
        assert_eq!(client.observe(11).is_some(), new.contains(&i));
    }
    // The worker loops run on Tokio's clock. Their reads and commits use
    // the fake chain and real encrypted stores.
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if h.nodes.iter().all(|n| h.world.key_epoch_changes(&n.addr).contains(&attempt)) {
            break;
        }
    }
    for n in &h.nodes {
        assert_eq!(h.world.key_epoch_changes(&n.addr).iter().filter(|&&e| e == attempt).count(), 1);
    }

    let ks = h.world.key_set_snapshot(&attempt, &h.addrs(&[0, 1, 2, 3, 4]));
    let d = h.world.new_pq_dkr(g, h.addrs(&new), &ks).unwrap();
    // No further network snapshot. The two epoch-change clients must
    // discover the DKR and its lazily created VSS sessions on their own.
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if h.world.dkr(&d).state_code == DKR_STATE_DONE {
            let mut complete = true;
            for i in new {
                complete &= h.share(i, &g, &attempt).await.is_some();
            }
            if complete {
                break;
            }
        }
    }
    drop(clients);
    assert_eq!(h.world.dkr(&d).state_code, DKR_STATE_DONE);
    assert!(h.world.dkr(&d).vss_sessions.iter().all(|v| h.world.vss_state(v).1 == vec![true; 8]));
    assert!(h.share(0, &g, &attempt).await.is_none());
    let mut after = Vec::new();
    for i in new {
        after.push(h.share(i, &g, &attempt).await.unwrap().1);
    }
    assert_eq!(consistent_prf(&before, 2), consistent_prf(&after, 2));
}

/// Leave the simulated chain in the dealing phase even after the network
/// reports rollback. Orphaned children would keep reading these resources.
#[tokio::test(start_paused = true)]
async fn rollback_stops_epoch_change_dkg_and_vss_polling() {
    use super::super::fake_chain::TxnKind;
    let h = Harness::new(4).await;
    let members = [0, 1, 2, 3];
    let ec = begin_attempt(&h, &members).await;
    let ks = h.world.key_set_snapshot(&ec, &h.addrs(&members));
    let node = &h.nodes[0].node;
    let mut clients = Clients::default();
    let mut obs = transition(h.addrs(&members), h.addrs(&members), None, ec);
    clients.reconcile(node, &obs);
    let old = clients.observe(10).unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let g = h.world.new_pq_dkg(h.addrs(&members), &ks);
    // Only node 0 is running. It creates all sessions, deals once and
    // keeps polling the others, whose dealers never appear.
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        clients.reconcile(node, &obs);
        let sessions = h.world.dkg(&g).vss_sessions;
        if sessions.len() == 4 && h.world.vss_state(&sessions[0]).1[0] {
            break;
        }
    }
    let v = h.world.dkg(&g).vss_sessions;
    assert_eq!(v.len(), 4);
    assert!(h.world.vss_state(&v[0]).1[0]);
    let txns = h.world.txn_log();
    for kind in [TxnKind::Commit, TxnKind::Ack] {
        assert_eq!(txns.iter().filter(|t| t.kind == kind && t.target == v[0]).count(), 1);
    }
    let reads = || [ec, g, v[0], v[1]].map(|id| h.world.session_reads(&id));
    let active = reads();
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(reads().iter().zip(active).all(|(&now, previous)| now > previous));

    obs.epoch_change = None;
    clients.reconcile(node, &obs);
    assert!(old.same_channel(&clients.observe(10).unwrap()));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let retired = reads();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(reads(), retired);
}

/// A node can restart after ACKing its dealer contributions but before
/// assembling a share. Only the promoted network snapshot is available.
#[tokio::test(start_paused = true)]
async fn promoted_client_recovers_unfinished_dkg_and_then_goes_idle() {
    let mut h = Harness::new(4).await;
    let members = [0, 1, 2, 3];
    let (g, ec) = start_dkg(&mut h, &members).await;
    h.world.start_dealing_phase(&g);
    let view = Round { epoch_change: Some(ec), sessions: vec![g] };
    h.round(&members, &view).await;
    // Node 0 ACKs the remaining dealings, then goes away before DONE.
    h.round(&[0], &view).await;
    for _ in 0..5 {
        h.round(&[1, 2, 3], &view).await;
        if h.world.dkg(&g).state == DKG_STATE_DONE {
            break;
        }
    }
    assert_eq!(h.world.dkg(&g).state, DKG_STATE_DONE);
    assert!(h.share(0, &g, &ec).await.is_none());
    h.restart(0).await;
    let mut obs = transition(h.addrs(&members), vec![], Some(ec), [0; 32]);
    obs.epoch_change = None;
    obs.pq_secret_sessions.push(g);
    let mut clients = Clients::default();
    let node = &h.nodes[0].node;
    let previous = h.world.session_reads(&g);
    clients.reconcile(node, &obs);
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if h.share(0, &g, &ec).await.is_some() {
            break;
        }
    }
    assert_eq!(h.share(0, &g, &ec).await.unwrap().0, g);
    clients.reconcile(node, &obs);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(h.world.session_reads(&g), previous + 1, "completed client kept polling");
}
