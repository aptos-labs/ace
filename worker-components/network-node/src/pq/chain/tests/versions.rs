// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Version routing: where a session belongs, which writes are skipped, which aborts mean "not
//! live" or "already active".

use super::super::versions::{classify, is_already_active_abort, is_not_live_abort, SessionModule, Versions};
use super::super::SessionKind;

fn long(b: u8) -> String {
    format!("0x{}", hex::encode([b; 32]))
}

#[test]
fn a_session_belongs_to_the_version_in_its_resource_type() {
    let types = vec![
        "0x1::object::ObjectCore".to_string(),
        format!("{}::pq_dkr::Session", long(0xab)),
    ];
    assert_eq!(classify(&types), Some(([0xab; 32], SessionModule::PqDkr)));
    for (module, expected) in [
        ("epoch_change", SessionModule::EpochChange),
        ("pq_dkg", SessionModule::PqDkg),
        ("pq_vss", SessionModule::PqVss),
    ] {
        let t = vec![format!("{}::{}::Session", long(0x0c), module)];
        assert_eq!(classify(&t), Some(([0x0c; 32], expected)), "{module}");
    }
    // Short addresses are padded; other resources are not sessions.
    assert_eq!(classify(&["0xc::pq_vss::Session".to_string()]).unwrap().0[31], 0x0c);
    assert_eq!(classify(&[format!("{}::pq_dkg::SignerStore", long(1))]), None);
    assert_eq!(classify(&[format!("{}::voting::Session", long(1))]), None);
    assert_eq!(classify(&[format!("{}::pq_dkg::Session<u8>::x", long(1))]), None);
    assert_eq!(classify(&[]), None);
}

#[test]
fn only_pq_dkg_and_pq_dkr_are_worked_on_as_sessions() {
    assert_eq!(SessionModule::PqDkg.kind(), SessionKind::PqDkg);
    assert_eq!(SessionModule::PqDkr.kind(), SessionKind::PqDkr);
    assert_eq!(SessionModule::PqVss.kind(), SessionKind::Other);
    assert_eq!(SessionModule::EpochChange.kind(), SessionKind::Other);
}

#[test]
fn writes_go_through_only_to_the_current_version() {
    let v = Versions::default();
    let (old, new) = ([1u8; 32], [2u8; 32]);
    assert!(v.writable(&old), "nothing read yet: the chain decides");
    assert_eq!(v.read(), None);

    v.set(old, Some(old));
    assert!(v.writable(&old) && !v.writable(&new));
    assert_eq!(v.read(), Some(old));

    // The core moved on; the new version is not activated yet, so its predecessor's final state
    // is read: reads go to the old version, writes to it are skipped.
    v.set(new, Some(old));
    assert!(!v.writable(&old) && v.writable(&new));
    assert_eq!(v.read(), Some(old));
    assert!(v.note_skipped(&old), "logged the first time");
    assert!(!v.note_skipped(&old));

    // No state read this iteration: other reads go to the current version.
    v.set(new, None);
    assert_eq!(v.read(), Some(new));
}

#[test]
fn session_versions_are_remembered() {
    let v = Versions::default();
    assert_eq!(v.session(&[7; 32]), None);
    v.remember([7; 32], [1; 32], SessionModule::PqVss);
    assert_eq!(v.session(&[7; 32]), Some(([1; 32], SessionModule::PqVss)));
}

#[test]
fn live_aborts_are_recognized() {
    let addr = long(0xab);
    let not_live = format!(
        "transaction failed: Move abort in {addr}::live: E_NOT_LIVE(0x30001): The core does not point at this version"
    );
    assert!(is_not_live_abort(&not_live));
    assert!(is_not_live_abort(&format!("on_dealer_commit: transaction failed: Move abort in {addr}::live: 0x30001")));
    assert!(!is_not_live_abort(&format!("transaction failed: Move abort in {addr}::pq_vss: E_WRONG_STATE(0x30003)")));
    assert!(!is_not_live_abort(&format!("Move abort in {addr}::pq_vss: 0x30001")), "another module's code 1");
    assert!(!is_not_live_abort("timeout waiting for transaction 0x30001ab"));

    let already = format!("transaction failed: Move abort in {addr}::live: E_ALREADY_ACTIVE(0x80004): already");
    assert!(is_already_active_abort(&already));
    assert!(!is_already_active_abort(&not_live));
}
