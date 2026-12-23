// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One recipient at a single position. Persist before ACK.

use super::*;

pub(super) async fn run(node: Arc<NodeContext>, id: Addr, position: usize) {
    while node.session_active(&id) && client::retry("vss recipient", &id, advance(&node, id, position).await).await {}
}

pub(super) async fn advance(node: &NodeContext, id: Addr, position: usize) -> Result<bool> {
    let v = node.chain.pq_vss(&id).await?;
    if v.is_terminal() || !node.session_active(&id) {
        return Ok(true);
    }
    if v.s.share_holders.get(position) != Some(&node.me()) {
        bail!("not the holder of VSS position {position}");
    }
    #[cfg(test)]
    if node.cfg.faults.withhold_acks_from_others && v.s.dealer != node.me() {
        return Ok(true);
    }
    match v.s.state_code {
        VSS_STATE_DEALER_COMMIT => Ok(false),
        VSS_STATE_RECIPIENT_ACK => node.ack_position(&v, position).await,
        _ => Ok(true),
    }
}

impl NodeContext {
    /// Position `p` of this node in `v`: pull `ct_{j,p}` from the dealer unless it is stored,
    /// verify, store, ACK (protocols.md §6.6). `true` once nothing is left to do for it.
    async fn ack_position(&self, v: &PqVssSession, p: usize) -> Result<bool> {
        if v.s.share_holder_acks[p] {
            return Ok(true);
        }
        // A real read, not the manifest: an ACK must mean "stored". A position with no pinned key
        // gets no ciphertext and never ACKs.
        let Some((bucket, name)) = self.vss_scratch_slot(v, p)? else { return Ok(true) };
        // The dealer registered with the same attempt the position's pin names.
        let ec = v.s.recipient_keys[p].ok_or_else(|| anyhow::anyhow!("position {p} has no pinned key"))?;
        let stored = self.store.get_scratch(&bucket, &name).await?.is_some()
            || self
                .pull(&v.s.dealer, &ec, MsgKind::Dealing, &v.addr, p as u64, p as u64, |body| async move {
                    let share = self.verify_dealing(v, p, &body).await?;
                    self.store.put_scratch(&bucket, &name, &pilvi::serialize_share(&share)).await
                })
                .await;
        if !stored {
            return Ok(false);
        }
        let position = match v.layout {
            VssLayout::Single { .. } => None,
            VssLayout::Dual { .. } => Some(p as u64),
        };
        self.chain.vss_ack(&v.addr, position).await.context("ACK")?;
        Ok(true)
    }
}
