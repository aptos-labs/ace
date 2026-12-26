// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! A DKG worker owns the dealer for its index and every recipient client.

use super::*;

pub(super) async fn run(node: Arc<NodeContext>, id: Addr) {
    let mut children = vss::Clients::default();
    while client::retry("dkg", &id, advance(&node, id, &mut children).await).await {}
}

pub(super) async fn advance(node: &Arc<NodeContext>, id: Addr, children: &mut vss::Clients) -> Result<bool> {
    let mut g = node.chain.pq_dkg(&id).await?;
    let ec = g.epoch_change;
    let Some(i) = g.workers.iter().position(|w| *w == node.me()) else { return Ok(true) };
    if node.is_erased(&ec) || g.state == DKG_STATE_FAIL {
        return Ok(true);
    }
    // Whatever stage the DKG is in (also after a restart), its sessions belong to `ec`.
    node.note_sessions(&ec, std::iter::once(id).chain(g.vss_sessions.iter().copied()));
    if dkg_dealing(g.state) {
        let can_deal = node.store.get_epoch_seed(&ec).await?.is_some();
        let mut discover = |g: &PqDkgSession| {
            node.note_sessions(&ec, std::iter::once(id).chain(g.vss_sessions.iter().copied()));
            let dealer = if can_deal { node.bind_dealer(&g.vss_sessions, i, SeedSource::Epoch(ec)) } else { None };
            children.discover(node, &g.vss_sessions, Positions::All, dealer);
        };
        discover(&g);
        if node.should_touch(g.state == DKG_STATE_START_VSSS, Some(i), g.workers.len())
            || node.phase_expired(g.state == DKG_STATE_VSS_IN_PROGRESS, |now| g.dealing_phase_expired(now)).await
        {
            node.chain.touch_pq_dkg(&id).await?;
            g = node.chain.pq_dkg(&id).await?;
            if dkg_dealing(g.state) {
                discover(&g);
            }
        }
    }
    if g.state != DKG_STATE_DONE {
        return Ok(g.state == DKG_STATE_FAIL);
    }
    children.stop().await;
    if !node.has_share_from(&addr_hex(&id), &ec, &id).await? && !node.dkg_finish(&id, &g, i).await? {
        return Ok(false);
    }
    node.dkg_cleanup(&g, i).await;
    Ok(true)
}

impl NodeContext {
    /// DKG DONE: sum the contributions of every qualified dealer into this node's share and
    /// persist it. `false` while a contribution is missing.
    async fn dkg_finish(&self, g_addr: &Addr, g: &PqDkgSession, my_idx: usize) -> Result<bool> {
        let (ec, kid) = (g.epoch_change, addr_hex(g_addr));
        let qualified: Vec<usize> =
            (0..g.vss_sessions.len()).filter(|&j| g.qualified.get(j).copied().unwrap_or(false)).collect();
        let addrs: Vec<Addr> = qualified.iter().map(|&j| g.vss_sessions[j]).collect();
        let mut parts = Vec::with_capacity(addrs.len());
        for (j, (_, s)) in qualified.iter().zip(self.received_shares(&addrs, my_idx).await?) {
            let Some(s) = s else {
                self.warn_once(format!("dkg-missing/{kid}/{j}"), || {
                    format!(
                        "pq: [dkg {}] no share from qualified dealer {} (ACKed but not in the store?)",
                        short(g_addr),
                        j
                    )
                });
                return Ok(false);
            };
            parts.push(s);
        }
        let share = pilvi::aggregate(&parts).map_err(|e| anyhow!("pilvi aggregate: {e}"))?;
        drop(parts);
        if share.index() as usize != my_idx {
            bail!("aggregated share has index {} but this node is worker {}", share.index(), my_idx);
        }
        self.store.put_share(&kid, &ec, &encode_share_record(g_addr, &share)).await.context("persist DKG share")?;
        wlog!(
            "pq: [dkg {}] share persisted (epoch change {}, {} qualified dealers)",
            short(g_addr),
            short(&ec),
            qualified.len()
        );
        Ok(true)
    }

    /// Erase the per-dealer contributions once the DKG share is persisted.
    async fn dkg_cleanup(&self, g: &PqDkgSession, my_idx: usize) {
        for v_addr in &g.vss_sessions {
            match self.chain.pq_vss(v_addr).await {
                Ok(v) => {
                    if let Ok(Some((ec, name))) = self.vss_scratch_slot(&v, my_idx) {
                        if let Err(e) = self.store.delete_scratch(&ec, &name).await {
                            wlog!("pq: [vss {}] erase contribution: {:#}", short(v_addr), e);
                        }
                    }
                }
                Err(e) => wlog!("pq: [vss {}] read for cleanup: {:#}", short(v_addr), e),
            }
        }
        self.forget_vss(&g.vss_sessions);
    }
}
