// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `network::state_view_bcs` decoding, and what the maintainer derives from it.

use super::*;
use crate::state_view::view::EpochSpec;
use crate::state_view::Snapshot;
use vss_common::pke::EncryptionKey;

#[test]
fn state_view_decodes_in_move_field_order() {
    let s = Snapshot::decode(&state_view(1_000, true, true).values(), Some(42)).unwrap();
    assert_eq!(s.version(), [0xA1; 32]);
    assert_eq!(s.successor(), None);
    assert_eq!(s.ledger_version, Some(42));
    assert_eq!(s.cur_nodes(), vec![[0x01; 32], [0x02; 32]]);
    assert_eq!(s.view.nodes[1].endpoint, "http://n2");
    assert!(matches!(&s.view.nodes[0].epoch_key, Some(EncryptionKey::XWing(k)) if k.pk == vec![9, 9, 9]));
    assert!(s.view.nodes[1].epoch_key.is_none());
    let secret = &s.view.secrets[0];
    assert_eq!((secret.keypair_id, secret.session, secret.expected_usage), ([0x51; 32], [0x52; 32], 16));
    let p = s.view.proposals[1].as_ref().unwrap();
    let EpochSpec::V1 { version, nodes, new_secrets, .. } = &p.epoch_spec;
    assert_eq!((*version, nodes.len(), new_secrets[0].expected_usage), ([0xA2; 32], 1, 16));
    assert_eq!((p.target_epoch, p.votes.clone(), p.voting_passed), (8, vec![true, false], true));
    let info = s.view.epoch_change_info.as_ref().unwrap();
    assert_eq!((info.triggering_proposal_idx, info.next_version), (Some(1), [0xA2; 32]));
    assert!(info.requires_pq_keys && !info.failed);
}

#[test]
fn trailing_bytes_are_rejected() {
    let mut b = state_view(1_000, false, false);
    b.byte(0);
    assert!(Snapshot::decode(&b.values(), None).is_err());
}

#[test]
fn successor_is_shown_once_handed_over() {
    let mut b = state_view(1_000, false, false);
    b.0[32..64].copy_from_slice(&[0xA2; 32]);
    assert_eq!(Snapshot::decode(&b.values(), None).unwrap().successor(), Some([0xA2; 32]));
}

#[test]
fn pq_observation_reads_epoch_changes_and_secrets() {
    let s = Snapshot::decode(&state_view(1_000, false, true).values(), Some(5)).unwrap();
    let obs = s.pq_observation();
    assert_eq!(obs.epoch, 7);
    assert_eq!(obs.ledger_version, Some(5));
    assert_eq!((obs.pq_current, obs.pq_previous), (Some([0xE1; 32]), Some([0xE0; 32])));
    assert_eq!(obs.pq_secret_sessions, vec![[0x52; 32]]);
    assert_eq!(obs.pq_secrets, vec![([0x51; 32], 16)]);
    let ec = obs.epoch_change.unwrap();
    assert_eq!((ec.session, ec.nxt_nodes), ([0xE2; 32], vec![[0x03; 32]]));
    assert!(ec.requires_pq_keys && !ec.failed);
}

#[test]
fn touch_is_due_on_running_change_passed_proposal_or_epoch_end() {
    let decode = |start, passed, running| Snapshot::decode(&state_view(start, passed, running).values(), None).unwrap();
    assert!(!decode(1_000, false, false).touch_due(5_999));
    assert!(decode(1_000, false, false).touch_due(6_000));
    assert!(decode(1_000, true, false).touch_due(0));
    assert!(decode(1_000, false, true).touch_due(0));
}
