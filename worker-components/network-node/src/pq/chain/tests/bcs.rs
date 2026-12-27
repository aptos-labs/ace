// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The BCS mirrors decode the Move structs' field order.

use super::super::aptos::xwing_from_pke;
use super::super::*;
use crate::pq::types::VssLayout;
use vss_common::pke;

/// `pq_vss::HolderInfo`.
#[derive(serde::Serialize, Clone)]
struct InfoMirror {
    pk: pke::EncryptionKey,
    endpoint: String,
}

fn info() -> InfoMirror {
    let (ek, _) = vss_common::pke_xwing::keygen_from_seed(&[1u8; vss_common::pke_xwing::DECAPSULATION_KEY_BYTES]);
    InfoMirror { pk: pke::EncryptionKey::XWing(ek), endpoint: "http://n".into() }
}

fn keyed(pattern: &[bool]) -> Vec<Option<InfoMirror>> {
    pattern.iter().map(|k| k.then(info)).collect()
}

fn has_key(v: &[Option<HolderInfo>]) -> Vec<bool> {
    v.iter().map(Option::is_some).collect()
}

/// Field order of `pq_vss::Session` (wire-formats §5.5).
#[derive(serde::Serialize)]
struct VssMirror {
    dealer: Addr,
    share_holders: Vec<Addr>,
    threshold: u64,
    holder_infos: Vec<Option<InfoMirror>>,
    state_code: u8,
    deal_time_micros: u64,
    commitments: Vec<Vec<u8>>,
    ct_digests: Vec<Vec<u8>>,
    challenge_seed: Vec<u8>,
    z_hash: Vec<u8>,
    share_holder_acks: Vec<bool>,
    reveal_verified: Vec<bool>,
    old_size: u64,
    new_threshold: u64,
}

fn vss_mirror(holders: usize, old_size: u64, new_threshold: u64) -> VssMirror {
    VssMirror {
        dealer: [1; 32],
        share_holders: vec![[2; 32]; holders],
        threshold: 2,
        holder_infos: (0..holders).map(|i| (i != 1).then(info)).collect(),
        state_code: 2,
        deal_time_micros: 77,
        commitments: vec![vec![9; 32]; holders],
        ct_digests: vec![vec![8; 32]; holders],
        challenge_seed: vec![7; 32],
        z_hash: vec![6; 32],
        share_holder_acks: (0..holders).map(|i| i == 0).collect(),
        reveal_verified: vec![false; holders],
        old_size,
        new_threshold,
    }
}

#[test]
fn pq_vss_single_session_bcs_and_layout() {
    let m = vss_mirror(4, 0, 0);
    let s: PqVssSessionBcs = bcs::from_bytes(&bcs::to_bytes(&m).unwrap()).unwrap();
    assert_eq!(has_key(&s.holder_infos), vec![true, false, true, true]);
    let first = s.holder_infos[0].as_ref().unwrap();
    assert_eq!(first.endpoint, "http://n");
    assert_eq!(first.xwing_key().unwrap(), xwing_from_pke(info().pk).unwrap());
    assert_eq!(s.deal_time_micros, 77);
    assert_eq!(s.share_holder_acks, vec![true, false, false, false]);
    assert_eq!(s.layout().unwrap(), VssLayout::Single { n: 4, t: 2 });
}

#[test]
fn pq_vss_dual_session_layout_comes_from_its_tail() {
    let m = vss_mirror(9, 4, 3);
    let s: PqVssSessionBcs = bcs::from_bytes(&bcs::to_bytes(&m).unwrap()).unwrap();
    assert_eq!((s.old_size, s.new_threshold), (4, 3));
    assert_eq!(s.layout().unwrap(), VssLayout::Dual { n_old: 4, t_old: 2, n_new: 5, t_new: 3 });
    let bad = vss_mirror(4, 4, 2);
    let s: PqVssSessionBcs = bcs::from_bytes(&bcs::to_bytes(&bad).unwrap()).unwrap();
    assert!(s.layout().is_err(), "an old segment must leave a new one");
}

#[test]
fn pq_dkg_session_bcs_layout() {
    #[derive(serde::Serialize)]
    struct Dkg {
        caller: Addr,
        workers: Vec<Addr>,
        threshold: u64,
        expected_usage: u64,
        note: String,
        state: u8,
        vss_sessions: Vec<Addr>,
        qualified: Vec<bool>,
        epoch_change: Addr,
        worker_infos: Vec<Option<InfoMirror>>,
        vss_start_micros: u64,
    }
    let g = Dkg {
        caller: [1; 32],
        workers: vec![[2; 32]; 4],
        threshold: 2,
        expected_usage: 16,
        note: "n".into(),
        state: 1,
        vss_sessions: vec![[3; 32]],
        qualified: vec![],
        epoch_change: [9; 32],
        worker_infos: keyed(&[true, true, true, false]),
        vss_start_micros: 1234,
    };
    let back: PqDkgSession = bcs::from_bytes(&bcs::to_bytes(&g).unwrap()).unwrap();
    assert_eq!(back.epoch_change, [9; 32]);
    assert_eq!(has_key(&back.worker_infos), vec![true, true, true, false]);
    assert_eq!(back.vss_start_micros, 1234);
    assert!(!back.dealing_phase_expired(1234 + DEALING_PHASE_MICROS - 1));
    assert!(back.dealing_phase_expired(1234 + DEALING_PHASE_MICROS));
}

#[test]
fn pq_dkr_session_bcs_layout() {
    #[derive(serde::Serialize)]
    struct Dkr {
        caller: Addr,
        original_session: Addr,
        previous_session: Addr,
        old_epoch_change: Addr,
        expected_usage: u64,
        note: String,
        current_nodes: Vec<Addr>,
        current_threshold: u64,
        new_nodes: Vec<Addr>,
        new_threshold: u64,
        state_code: u8,
        vss_sessions: Vec<Addr>,
        q_rho: Vec<u64>,
        recon_session: Addr,
        new_holder_acks: Vec<bool>,
        epoch_change: Addr,
        old_infos: Vec<Option<InfoMirror>>,
        new_infos: Vec<Option<InfoMirror>>,
        vss_start_micros: u64,
        ack_deadline_micros: u64,
    }
    let d = Dkr {
        caller: [1; 32],
        original_session: [2; 32],
        previous_session: [3; 32],
        old_epoch_change: [4; 32],
        expected_usage: 16,
        note: String::new(),
        current_nodes: vec![[4; 32]; 4],
        current_threshold: 2,
        new_nodes: vec![[5; 32]; 4],
        new_threshold: 2,
        state_code: 4,
        vss_sessions: vec![],
        q_rho: vec![0, 3],
        recon_session: [6; 32],
        new_holder_acks: vec![false, true, false, false],
        epoch_change: [5; 32],
        old_infos: keyed(&[true, false, true, true]),
        new_infos: keyed(&[true; 4]),
        vss_start_micros: 77,
        ack_deadline_micros: 300_000_100,
    };
    let back: PqDkrSession = bcs::from_bytes(&bcs::to_bytes(&d).unwrap()).unwrap();
    assert_eq!((back.previous_session, back.old_epoch_change), ([3; 32], [4; 32]));
    assert_eq!(back.epoch_change, [5; 32]);
    assert_eq!(has_key(&back.old_infos), vec![true, false, true, true]);
    assert_eq!(has_key(&back.new_infos), vec![true; 4]);
    assert_eq!(back.old_endpoint(0).unwrap(), "http://n");
    assert!(back.old_endpoint(1).is_err());
    assert_eq!(back.vss_start_micros, 77);
    assert_eq!(back.ack_deadline_micros, 300_000_100);
    assert_eq!((back.recon_session, back.new_holder_acks.clone()), ([6; 32], vec![false, true, false, false]));
    // PUBLISH_MASKED_SECRET: the dealing phase is over, whatever the time.
    assert!(!back.dealing_phase_expired(u64::MAX));
}

#[test]
fn share_key_bcs_decodes_pke_enum() {
    let (ek, _) = crate::pq::keys::share_keypair(&[1u8; 32]);
    let b = bcs::to_bytes(&pke::EncryptionKey::XWing(ek.clone())).unwrap();
    // 1219-byte encoding as pinned by wire-formats.md §2.4 (the `pk` of `RegData`).
    assert_eq!(b.len(), 1219);
    let back: pke::EncryptionKey = bcs::from_bytes(&b).unwrap();
    assert_eq!(xwing_from_pke(back).unwrap(), ek);
}
