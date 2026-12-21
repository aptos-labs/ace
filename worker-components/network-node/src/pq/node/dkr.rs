// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Independent clients for the two committees. Both sides use the same
//! ledger-time window for masked openings.

use super::*;

pub(super) mod destination;
pub(super) mod source;

impl NodeContext {
    /// After Q_ρ froze: erase what we received in dual sessions outside Q_ρ (cancelled masks).
    pub(super) async fn dkr_cleanup_unused(&self, d: &PqDkrSession, segment: Segment) {
        let me = self.me();
        for (j, v_addr) in d.vss_sessions.iter().enumerate() {
            if d.q_rho.contains(&(j as u64)) {
                continue;
            }
            if let Ok(v) = self.chain.pq_vss(v_addr).await {
                for p in v.positions_of(&me) {
                    if !v.layout.locate(p).is_some_and(|(s, _)| s == segment) {
                        continue;
                    }
                    if let Ok(Some((ec, name))) = self.vss_scratch_slot(&v, p) {
                        let _ = self.store.delete_scratch(&ec, &name).await;
                    }
                }
            }
        }
        self.forget_vss(&d.vss_sessions);
    }
}
