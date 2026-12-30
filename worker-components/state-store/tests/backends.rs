// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Integration tests against real Redis / Postgres / S3-compatible servers.
//!
//! Ignored by default. Run with the backend features and the server URLs:
//!
//! ```sh
//! ACE_TEST_REDIS_URL=redis://127.0.0.1:6379/0 \
//! ACE_TEST_POSTGRES_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres \
//! ACE_TEST_S3_URL='s3://ace-test/it?endpoint=http://127.0.0.1:9000&region=us-east-1' \
//! AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin \
//!   cargo test -p ace-state-store --all-features --test backends -- --ignored
//! ```
//!
//! `scripts/state-store-it.sh` starts the three servers in docker and runs this.

#![allow(dead_code, unused_imports)]

use ace_state_store::{open, PqState, Role, StateStore};
use std::sync::Arc;

fn url(var: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| panic!("{var} must be set for this ignored test"))
}

fn unique_prefix() -> String {
    let n: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    format!("it-{n:x}")
}

async fn exercise(url: &str) {
    let raw = open(url).await.expect("open backend");
    ace_state_store::conformance::run(raw.as_ref(), &unique_prefix()).await;
    let second = open(url).await.expect("open second handle");
    ace_state_store::conformance::shared(raw.as_ref(), second.as_ref(), &unique_prefix()).await;

    // Typed layer end to end, including reopen and deleting a session directory.
    let st = PqState::open(raw.clone()).await.expect("open typed");
    let (s1, s2, ec1, ec2) = ([1u8; 32], [2u8; 32], [11u8; 32], [12u8; 32]);
    let share = vec![0x5Au8; 487 * 1024];
    st.put_epoch_seed(&ec1, &[1u8; 32]).await.unwrap();
    st.put_epoch_seed(&ec2, &[2u8; 32]).await.unwrap();
    st.put_item(Role::Shares, &s1, Some("t1"), "my-result", &share).await.unwrap();
    st.put_item(Role::Shares, &s2, Some("t2"), "my-result", &share).await.unwrap();
    drop(st);

    let raw = open(url).await.expect("reopen backend");
    let st = PqState::open(raw.clone()).await.expect("reopen typed");
    assert!(st.epoch_changes().await.unwrap().contains(&ec1));
    assert_eq!(&**st.get_item(Role::Shares, &s2, "my-result").await.unwrap().unwrap(), &share[..]);
    assert_eq!(st.get_tag(Role::Shares, &s1).await.unwrap().as_deref(), Some("t1"));
    assert!(st.sessions(Role::Shares).await.unwrap().contains(&s1));
    st.delete_session(Role::Shares, &s1).await.unwrap();
    assert!(st.get_item(Role::Shares, &s1, "my-result").await.unwrap().is_none());
    assert_eq!(*st.get_epoch_seed(&ec2).await.unwrap().unwrap(), [2u8; 32]);

    // Clean up.
    st.delete_session(Role::Shares, &s2).await.unwrap();
    st.gc_where(|e| *e != ec1 && *e != ec2).await.unwrap();
    let r = st.gc_where(|_| false).await.unwrap();
    assert!(r.seeds_deleted.contains(&ec1) && r.seeds_deleted.contains(&ec2));
}

#[cfg(feature = "redis")]
#[tokio::test]
#[ignore = "needs a Redis server; set ACE_TEST_REDIS_URL"]
async fn redis_backend() {
    exercise(&url("ACE_TEST_REDIS_URL")).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "needs a Postgres server; set ACE_TEST_POSTGRES_URL"]
async fn postgres_backend() {
    exercise(&url("ACE_TEST_POSTGRES_URL")).await;
}

#[cfg(feature = "s3")]
#[tokio::test]
#[ignore = "needs an S3-compatible server (e.g. MinIO); set ACE_TEST_S3_URL + AWS_* creds"]
async fn s3_backend() {
    exercise(&url("ACE_TEST_S3_URL")).await;
}
