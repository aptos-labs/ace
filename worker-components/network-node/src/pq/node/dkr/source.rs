// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Old holder. Drive dealing, ACK the old segment and prepare the opening.

use super::*;

pub(in crate::pq::node) async fn run(node: Arc<NodeContext>, id: Addr) {
    let mut children = vss::Clients::default();
    while client::retry("dkr source", &id, advance(&node, id, &mut children).await).await {}
}

pub(in crate::pq::node) async fn advance(
    node: &Arc<NodeContext>,
    id: Addr,
    children: &mut vss::Clients,
) -> Result<bool> {
    let mut d = node.chain.pq_dkr(&id).await?;
    let Some(i) = d.current_nodes.iter().position(|a| *a == node.me()) else { return Ok(true) };
    let old = d.old_epoch_change;
    let attempt = d.epoch_change;
    if node.is_erased(&attempt) || matches!(d.state_code, DKR_STATE_DONE | DKR_STATE_FAIL) {
        node.drop_opening_caches(&id);
        return Ok(true);
    }
    node.note_dkr_sessions(&id, &d, &old);
    if dkr_dealing(d.state_code) {
        // The old share can arrive late. Start its dealer only once
        // the producing session has been checked against the store.
        let can_deal = node.has_share_from(&addr_hex(&d.original_session), &old, &d.previous_session).await?;
        let mut discover = |d: &PqDkrSession| {
            let dealer =
                if can_deal { node.bind_dealer(&d.vss_sessions, i, SeedSource::Dkr { old, attempt }) } else { None };
            children.discover(node, &d.vss_sessions, Positions::Segment(Segment::Old), dealer);
        };
        discover(&d);
        if node.should_touch(d.state_code == DKR_STATE_START_VSSS, Some(i), d.current_nodes.len())
            || node.phase_expired(d.state_code == DKR_STATE_VSS_IN_PROGRESS, |now| d.dealing_phase_expired(now)).await
        {
            node.chain.touch_pq_dkr(&id).await?;
            d = node.chain.pq_dkr(&id).await?;
            node.note_dkr_sessions(&id, &d, &old);
            if dkr_dealing(d.state_code) {
                discover(&d);
            }
        }
    }
    if d.state_code != DKR_STATE_AWAIT_DIGESTS {
        return Ok(matches!(d.state_code, DKR_STATE_DONE | DKR_STATE_FAIL));
    }
    if node.chain.now_micros().await? >= d.opening_deadline_micros {
        node.drop_opening_caches(&id);
        node.chain.touch_pq_dkr(&id).await?;
        return Ok(false);
    }
    if children.stop().await {
        node.dkr_cleanup_unused(&d, Segment::Old).await;
        // Warm the cache once. A pull can also generate the opening on demand.
        if node.has_share_from(&addr_hex(&d.original_session), &old, &d.previous_session).await? {
            node.prepare_opening(&id, &d, i, &old).await?;
        }
    }
    // A prepared (or withheld) opening does not end our timeout duty.
    Ok(false)
}

impl NodeContext {
    /// The old-holder item: once Q_ρ is frozen, prepare `y_i` so pulls are answered quickly (and
    /// log what is still missing). Serving itself is [`NodeContext::serve_opening`].
    /// `old`: where `s_i` is stored (the DKR's old epoch change).
    async fn prepare_opening(&self, d_addr: &Addr, d: &PqDkrSession, i: usize, old: &Addr) -> Result<()> {
        let acked = self.q_rho_acks(d, i).await?;
        let f = Self::old_fault_bound(d);
        if !may_serve_masked_opening(acked, f) {
            wlog!(
                "pq: [dkr {}] old holder {}: ACKed only {} of the {} Q_ρ sessions (needs f + 1 = {}), the others \
                 revealed a_j(β_{}) publicly, so y_{} could expose s_{}; withholding the masked opening",
                short(d_addr),
                i,
                acked,
                d.q_rho.len(),
                f + 1,
                i,
                i,
                i
            );
            return Ok(());
        }
        self.masked_opening(d_addr, d, i, old).await?;
        Ok(())
    }
}
