// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Shared polling policy and ownership of child protocol instances.

use super::*;
use std::future::Future;
use tokio::task::JoinSet;

pub(super) const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// A protocol reports true once its local duties have finished.
pub(super) async fn retry(role: &str, session: &Addr, result: Result<bool>) -> bool {
    match result {
        Ok(true) => return false,
        Ok(false) => {}
        Err(e) => wlog!("pq: [{} {}] {:#}", role, short(session), e),
    }
    tokio::time::sleep(POLL_INTERVAL).await;
    true
}

/// A parent's list of sub-sessions grows monotonically. Keep completed
/// identities until the parent exits so a repeated read never restarts one.
/// Dropping the parent cancels its subtree through JoinSet's drop guard.
#[derive(Default)]
pub(super) struct Children {
    started: HashSet<Addr>,
    tasks: JoinSet<()>,
}

impl Children {
    pub(super) fn start(&mut self, session: Addr, task: impl Future<Output = ()> + Send + 'static) {
        if self.started.insert(session) {
            self.tasks.spawn(task);
        }
    }

    pub(super) async fn finish(&mut self) {
        while let Some(result) = self.tasks.join_next().await {
            if let Err(e) = result {
                wlog!("pq: child client failed: {e}");
            }
        }
    }

    pub(super) async fn stop(&mut self) {
        self.tasks.shutdown().await;
    }
}
