// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Deterministic simulator boundary. A test may crash a worker between any
//! two rounds. No timers or detached tasks survive a round.

use super::*;

pub(in crate::pq) struct Round {
    pub epoch_change: Option<Addr>,
    pub sessions: Vec<Addr>,
}

pub(super) fn check(result: Result<bool>) {
    if let Err(e) = result {
        wlog!("pq: simulator step: {e:#}");
    }
}

impl NodeContext {
    pub(in crate::pq) async fn round(self: &Arc<Self>, round: &Round) {
        self.prune_opening_caches().await;
        if let Some(ec) = round.epoch_change {
            epoch_change::register(self, ec).await.unwrap();
        }
        join_all(round.sessions.iter().map(|&id| async move {
            let mut children = vss::Clients::for_round();
            match self.chain.session_kind(&id).await.unwrap() {
                SessionKind::PqDkg => check(dkg::advance(self, id, &mut children).await),
                SessionKind::PqDkr => {
                    let mut receivers = vss::Clients::for_round();
                    let (source, destination) = tokio::join!(
                        dkr::source::advance(self, id, &mut children),
                        dkr::destination::advance(self, id, &mut receivers)
                    );
                    check(source);
                    check(destination);
                    receivers.finish().await;
                }
                SessionKind::Other => {}
            }
            children.finish().await;
        }))
        .await;
    }
}
