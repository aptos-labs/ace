// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `core::handoff()` decoding: the state a version starts from before it is activated.

use super::*;
use crate::state_view::Snapshot;

#[test]
fn handoff_reads_as_the_new_versions_first_state() {
    let s = Snapshot::from_handoff([0xA2; 32], &handoff().values(), Some(9)).unwrap();
    assert_eq!((s.version(), s.successor(), s.ledger_version), ([0xA2; 32], None, Some(9)));
    assert_eq!(s.view.epoch, 3);
    assert_eq!(s.cur_nodes(), vec![[0x01; 32], [0x02; 32]]);
    assert_eq!(s.view.nodes[1].endpoint.as_deref(), Some("http://n2"));
    assert!(s.view.nodes[0].epoch_key.is_some() && s.view.nodes[1].epoch_key.is_none());
    assert!(s.view.proposals.is_empty() && s.view.epoch_change_info.is_none());
    let obs = s.pq_observation();
    assert_eq!((obs.pq_current, obs.pq_previous), (Some([0xE1; 32]), Some([0xE0; 32])));
    assert_eq!(obs.pq_secret_sessions, vec![[0x52; 32]]);
    assert!(obs.epoch_change.is_none());
}

#[test]
fn handoff_with_mismatched_vectors_is_rejected() {
    let mut b = Bcs::new();
    b.uleb(0).u64(3).u64(1_000).u64(5_000);
    b.uleb(2).addr(0x01).addr(0x02);
    b.uleb(1).byte(1).string("http://n1");
    b.addr(0xE1).uleb(2).byte(0).byte(0).addr(0).uleb(0);
    assert!(Snapshot::from_handoff([0xA2; 32], &b.values(), None).is_err());
}

#[test]
fn unknown_handoff_variant_is_rejected() {
    let mut b = handoff();
    b.0[0] = 1;
    assert!(Snapshot::from_handoff([0xA2; 32], &b.values(), None).is_err());
}
