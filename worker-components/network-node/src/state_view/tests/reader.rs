// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! [`StateViewReader`] against a fake view source: the current version's state, and its
//! handoff while it is not activated.

use super::*;
use crate::pq::types::addr_hex;
use crate::state_view::reader::ViewSource;
use crate::state_view::StateViewReader;
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::sync::Mutex;
use vss_common::VersionedView;

const CORE: &str = "0xc0";

#[derive(Clone)]
enum Answer {
    Values(Vec<Value>, Option<u64>),
    Fail,
}

#[derive(Default)]
struct FakeViews {
    answers: Mutex<HashMap<String, Answer>>,
}

impl FakeViews {
    fn set(&self, function: &str, answer: Answer) {
        self.answers.lock().unwrap().insert(function.to_string(), answer);
    }

    /// `core::current()` is `version`; its state is `state` (`None`: the view aborts) and it
    /// is active iff `state` is given.
    fn version(&self, version: u8, state: Option<Vec<Value>>) {
        let v = addr_hex(&[version; 32]);
        self.set(&format!("{CORE}::core::current"), Answer::Values(vec![json!(v)], Some(1)));
        self.set(&format!("{v}::network::is_active"), Answer::Values(vec![json!(state.is_some())], Some(1)));
        let read = state.map_or(Answer::Fail, |s| Answer::Values(s, Some(10)));
        self.set(&format!("{v}::network::state_view_bcs"), read);
    }
}

impl ViewSource for FakeViews {
    async fn view(&self, function: &str) -> Result<VersionedView> {
        match self.answers.lock().unwrap().get(function).cloned() {
            Some(Answer::Values(values, version)) => Ok(VersionedView::Values(values, version)),
            Some(Answer::Fail) => Err(anyhow!("view call failed: Move abort E_NOT_ACTIVE")),
            None => Ok(VersionedView::NoSuchFunction),
        }
    }
}

#[tokio::test]
async fn reads_the_current_versions_state() {
    let views = FakeViews::default();
    views.version(0xA1, Some(state_view(1_000, false, false).values()));
    let r = StateViewReader::new(CORE).fetch(&views).await.unwrap();
    assert!(r.active);
    assert_eq!((r.snapshot.version(), r.read_version), ([0xA1; 32], Some([0xA1; 32])));
    assert_eq!(r.snapshot.ledger_version, Some(10));
}

#[tokio::test]
async fn version_not_yet_activated_reads_its_handoff() {
    let views = FakeViews::default();
    views.set(&format!("{CORE}::core::handoff"), Answer::Values(handoff().values(), Some(11)));
    let mut reader = StateViewReader::new(CORE);
    views.version(0xA2, None);
    let r = reader.fetch(&views).await.unwrap();
    assert!(!r.active);
    assert_eq!((r.snapshot.version(), r.read_version), ([0xA2; 32], None));
    assert_eq!((r.snapshot.view.epoch, r.snapshot.ledger_version), (3, Some(11)));

    views.version(0xA1, Some(state_view(1_000, false, false).values()));
    reader.fetch(&views).await.unwrap();
    views.version(0xA2, None);
    let r = reader.fetch(&views).await.unwrap();
    assert_eq!((r.active, r.read_version), (false, Some([0xA1; 32])));
}

#[tokio::test]
async fn failed_read_of_an_active_version_fails_the_iteration() {
    let views = FakeViews::default();
    views.version(0xA1, None);
    views.set(&format!("{}::network::is_active", addr_hex(&[0xA1; 32])), Answer::Values(vec![json!(true)], None));
    assert!(StateViewReader::new(CORE).fetch(&views).await.is_err());
}

#[tokio::test]
async fn a_non_core_address_is_named_as_such() {
    let err = StateViewReader::new(CORE).fetch(&FakeViews::default()).await.unwrap_err();
    assert!(format!("{err:#}").contains("--ace-deployment-addr"), "{err:#}");
}
