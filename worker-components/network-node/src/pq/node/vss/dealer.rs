// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One dealer, from commit through the ACK window and any ordered reveals.

use super::*;

pub(in crate::pq::node) async fn run(node: Arc<NodeContext>, id: Addr) {
    while node.session_active(&id) && client::retry("vss dealer", &id, advance(&node, id).await).await {}
}

pub(super) async fn advance(node: &NodeContext, id: Addr) -> Result<bool> {
    let v = node.chain.pq_vss(&id).await?;
    if v.is_terminal() || !node.session_active(&id) {
        return Ok(true);
    }
    if v.s.dealer != node.me() {
        bail!("unexpected dealer for VSS session");
    }
    node.deal_or_reveal(&v).await?;
    Ok(false)
}

impl NodeContext {
    async fn deal_or_reveal(&self, v: &PqVssSession) -> Result<()> {
        match v.s.state_code {
            VSS_STATE_DEALER_COMMIT => {
                let d = self.dealing(v, true).await?;
                self.chain.vss_commit(&v.addr, &d.dealing.commitments, &d.digests, &d.dealing.z_hash).await?;
                wlog!(
                    "pq: [vss {}] committed dealing ({} positions, backend {})",
                    short(&v.addr),
                    d.digests.len(),
                    self.vss.name()
                );
            }
            VSS_STATE_RECIPIENT_ACK => {
                let d = self.dealing(v, false).await?;
                if v.commitments32()? != d.dealing.commitments {
                    bail!("on-chain commitments differ from the regenerated dealing (seed lost or replaced?)");
                }
                // Recipients pull their ciphertexts (serve_dealing); nothing to send.
                let acks = &v.s.share_holder_acks;
                if acks.iter().any(|a| !a) && v.layout.reveal_allowed(acks) {
                    let now = self.chain.now_micros().await?;
                    let due =
                        v.s.deal_time_micros
                            .saturating_add(ACK_WINDOW_MICROS)
                            .saturating_add(self.cfg.reveal_grace_micros);
                    if now > due {
                        self.reveal_path(v, &d).await?;
                    }
                }
            }
            VSS_STATE_DEALER_REVEAL => {
                let d = self.dealing(v, false).await?;
                self.reveal_path(v, &d).await?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Complaint path: upload z, then reveal every non-ACKer's opening; resumes from the on-chain
    /// progress. `pq_vss` takes z and each opening in chunks, in order (`element_start` must be
    /// what is already there), and an opening only after all of z, so z goes chunk by chunk and
    /// then the openings in parallel, each one chunk by chunk.
    async fn reveal_path(&self, v: &PqVssSession, d: &CachedDealing) -> Result<()> {
        self.upload_z(v, d).await?;
        let todo: Vec<usize> = (0..v.s.share_holder_acks.len())
            .filter(|&p| !v.s.share_holder_acks[p] && !v.s.reveal_verified[p])
            .collect();
        let results = join_all(todo.iter().map(|&p| self.reveal_opening(v, d, p))).await;
        let mut failed = Vec::new();
        for (p, r) in todo.iter().zip(results) {
            if let Err(e) = r {
                wlog!("pq: [vss {}] reveal position {}: {:#}", short(&v.addr), p, e);
                failed.push(*p);
            }
        }
        if !failed.is_empty() {
            bail!("positions {failed:?} not revealed yet");
        }
        Ok(())
    }

    /// Reveal path, step 1: z, chunk by chunk from what is already on chain. The first chunk
    /// closes the ACK window.
    async fn upload_z(&self, v: &PqVssSession, d: &CachedDealing) -> Result<()> {
        let z_len = v.layout.z_len();
        let mut up = if v.s.state_code == VSS_STATE_DEALER_REVEAL {
            self.chain.vss_num_z_uploaded(&v.addr).await? as usize
        } else {
            wlog!(
                "pq: [vss {}] reveal path: {} recipient(s) did not ACK",
                short(&v.addr),
                v.s.share_holder_acks.iter().filter(|a| !**a).count()
            );
            0
        };
        while up < z_len {
            let end = (up + MAX_ELEMENTS_PER_TX).min(z_len);
            self.chain.vss_upload_z(&v.addr, up as u64, &d.dealing.z[up..end]).await.context("on_dealer_upload_z")?;
            up = end;
        }
        Ok(())
    }

    /// Reveal path, step 2 for position `p`: its opening, chunk by chunk from what is already on
    /// chain.
    async fn reveal_opening(&self, v: &PqVssSession, d: &CachedDealing, p: usize) -> Result<()> {
        let r = self.vss.reveal(&Self::params(v), &d.dealing, p)?;
        let mut m = self.chain.vss_reveal_progress(&v.addr, p as u64).await? as usize;
        while m < r.elements.len() {
            let end = (m + MAX_ELEMENTS_PER_TX).min(r.elements.len());
            let salt: &[u8] = if m == 0 { &r.salt } else { &[] };
            self.chain
                .vss_reveal(&v.addr, p as u64, m as u64, salt, &r.elements[m..end])
                .await
                .context("on_dealer_reveal")?;
            m = end;
        }
        wlog!("pq: [vss {}] revealed position {}", short(&v.addr), p);
        Ok(())
    }
}
