// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! New holder. ACK only the new segment, pull the openings and persist the
//! resulting share before voting for its digest.

use super::*;

pub(in crate::pq::node) async fn run(node: Arc<NodeContext>, id: Addr) {
    let mut children = vss::Clients::default();
    while client::retry("dkr destination", &id, advance(&node, id, &mut children).await).await {}
}

pub(in crate::pq::node) async fn advance(
    node: &Arc<NodeContext>,
    id: Addr,
    children: &mut vss::Clients,
) -> Result<bool> {
    let d = node.chain.pq_dkr(&id).await?;
    let Some(k) = d.new_nodes.iter().position(|a| *a == node.me()) else { return Ok(true) };
    if node.is_erased(&d.epoch_change) || d.state_code == DKR_STATE_FAIL {
        return Ok(true);
    }
    if d.state_code == DKR_STATE_DONE {
        // A restart after DONE can check a locally persisted digest, but
        // must never pull more openings or assemble a missing share.
        node.backoff.forget_session(&id);
        return node.new_share_persisted(&id, &d, k, &d.epoch_change).await;
    }
    node.note_dkr_sessions(&id, &d, &d.old_epoch_change);
    if dkr_dealing(d.state_code) {
        children.discover(node, &d.vss_sessions, Positions::Segment(Segment::New), None);
        return Ok(false);
    }
    if d.state_code != DKR_STATE_AWAIT_DIGESTS || node.chain.now_micros().await? >= d.opening_deadline_micros {
        return Ok(false);
    }
    if children.stop().await {
        node.dkr_cleanup_unused(&d, Segment::New).await;
    }
    node.receive_share(&id, &d, k, &d.epoch_change).await
}

impl NodeContext {
    /// The new-holder item: once Q_ρ is frozen, pull the masked openings, assemble and persist
    /// `s'_k = x − Σ_{j∈Q_ρ} b_j(β'_k)`, post the opening digest.
    async fn receive_share(&self, d_addr: &Addr, d: &PqDkrSession, k: usize, ec: &Addr) -> Result<bool> {
        if self.has_share_from(&addr_hex(&d.original_session), ec, d_addr).await? {
            return self.new_share_persisted(d_addr, d, k, ec).await;
        }
        let Some(open) = self.new_share_pending(d_addr, d, k)? else { return Ok(true) };
        // Pull the masked openings still missing, from every old holder (protocols.md §6.6).
        self.pull_openings(d_addr, d, k, &open).await;
        let Some((b, b_names)) = self.mask_shares(d_addr, d, k).await? else { return Ok(false) };
        let names = self.store.scratch_names(&open, &opening_prefix(d_addr)).await;
        let Some(dec) = self.decode_openings(d_addr, d, &open, &names).await? else { return Ok(false) };
        let b_sum = pilvi::aggregate(&b).map_err(|e| anyhow!("pilvi aggregate: {e}"))?;
        drop(b);
        let s_new = pilvi::assemble_new_share(&b_sum, &dec.x);
        let digest = pilvi::opening_digest(d_addr, &dec.x);
        drop(dec);
        drop(b_sum);
        if s_new.index() as usize != k {
            bail!("assembled share has index {} but this node is new holder {}", s_new.index(), k);
        }
        // Slow peers and decoding can run past the deadline.
        if self.chain.now_micros().await? >= d.opening_deadline_micros {
            return Ok(false);
        }
        self.persist_new_share(d_addr, d, ec, &s_new, &digest, names.len()).await?;
        drop(s_new);
        // Erase b_j(β'_k) and the received openings now that s'_k is persisted (x is gone).
        for (e, n) in &b_names {
            if let Err(err) = self.store.delete_scratch(e, n).await {
                wlog!("pq: [dkr {}] erase {}: {:#}", short(d_addr), n, err);
            }
        }
        if let Err(e) = self.store.delete_scratch_many(&open, &names).await {
            wlog!("pq: [dkr {}] erase openings: {:#}", short(d_addr), e);
        }
        self.backoff.forget_session(d_addr);
        if self.chain.now_micros().await? < d.opening_deadline_micros {
            self.chain.dkr_post_digest(d_addr, &digest).await?;
        }
        // A later read confirms the digest or observes DONE.
        Ok(false)
    }

    fn new_share_pending(&self, d_addr: &Addr, d: &PqDkrSession, k: usize) -> Result<Option<Addr>> {
        if d.new_holder_digests.get(k).is_some_and(|x| !x.is_empty()) {
            self.warn_once(format!("dkr-lost/{}", hex::encode(d_addr)), || {
                format!("pq: [dkr {}] digest posted but no new share in the store (store lost?)", short(d_addr))
            });
            return Ok(None);
        }
        let Some(open) = Self::opening_key(d, k)? else {
            wlog!(
                "pq: [dkr {}] new holder {} has no key in the attempt's key set: \
                 it receives no masked openings and sits this DKR out",
                short(d_addr),
                k
            );
            return Ok(None);
        };
        Ok(Some(open))
    }

    /// New holder `k` whose new share is persisted: post the stored digest if that has not
    /// happened yet; once DONE, compare it with the agreed one; erase it.
    async fn new_share_persisted(&self, d_addr: &Addr, d: &PqDkrSession, k: usize, ec: &Addr) -> Result<bool> {
        let dname = digest_name(d_addr);
        let posted = d.new_holder_digests.get(k).is_some_and(|x| !x.is_empty());
        if !posted && d.state_code == DKR_STATE_AWAIT_DIGESTS {
            let dg = self
                .store
                .get_scratch(ec, &dname)
                .await?
                .ok_or_else(|| anyhow!("new share persisted but its opening digest is missing"))?;
            let dg: [u8; 32] = dg.as_slice().try_into().map_err(|_| anyhow!("stored digest is not 32 bytes"))?;
            self.chain.dkr_post_digest(d_addr, &dg).await?;
            return Ok(false);
        }
        if d.state_code == DKR_STATE_DONE {
            if let Some(dg) = self.store.get_scratch(ec, &dname).await? {
                if dg.as_slice() != d.agreed_digest.as_slice() {
                    wlog!(
                        "pq: [dkr {}] WARNING: our opening digest differs from the agreed one; this node's new share is inconsistent",
                        short(d_addr)
                    );
                }
            }
        }
        if let Err(e) = self.store.delete_scratch(ec, &dname).await {
            wlog!("pq: [dkr {}] erase digest: {:#}", short(d_addr), e);
        }
        Ok(true)
    }

    /// `b_j(β'_k)` for every j ∈ Q_ρ (read concurrently), with where each is stored; `None` while
    /// one is missing.
    #[allow(clippy::type_complexity)]
    async fn mask_shares(
        &self,
        d_addr: &Addr,
        d: &PqDkrSession,
        k: usize,
    ) -> Result<Option<(Vec<pilvi::Share>, Vec<(Addr, String)>)>> {
        let pos = d.current_nodes.len() + k;
        let mut b = Vec::with_capacity(d.q_rho.len());
        let mut b_names = Vec::with_capacity(d.q_rho.len());
        for (&j, (v, s)) in d.q_rho.iter().zip(self.received_shares(&Self::q_rho_sessions(d), pos).await?) {
            let Some(s) = s else {
                self.warn_once(format!("dkr-b/{}/{}", hex::encode(d_addr), j), || {
                    format!("pq: [dkr {}] waiting for b_{}(β'_{}) (not stored, not revealed)", short(d_addr), j, k)
                });
                return Ok(None);
            };
            b.push(s);
            if let Some(slot) = self.vss_scratch_slot(&v, pos)? {
                b_names.push(slot);
            }
        }
        Ok(Some((b, b_names)))
    }

    /// RS-decode `x = r + ρ` from the masked openings stored under `names` (protocols.md §6.4).
    /// `None` while too few have arrived or they do not decode yet.
    async fn decode_openings(
        &self,
        d_addr: &Addr,
        d: &PqDkrSession,
        open: &Addr,
        names: &[String],
    ) -> Result<Option<pilvi::DecodedOpening>> {
        let (n_old, t) = (d.current_nodes.len(), d.current_threshold as usize);
        let f = t.saturating_sub(1);
        let mut ys = Vec::with_capacity(names.len());
        for name in names {
            if let Some(bytes) = self.store.get_scratch(open, name).await? {
                ys.push(pilvi::deserialize_masked_opening(&bytes).map_err(|e| anyhow!("stored opening: pilvi: {e}"))?);
            }
        }
        if ys.len() < t + f {
            return Ok(None);
        }
        let mut pi_seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(pi_seed.as_mut());
        let dec = match pilvi::decode_masked_openings(&ys, n_old, t, f, &pi_seed) {
            Ok(x) => x,
            Err(e) if ys.len() < n_old => {
                self.warn_once(format!("dkr-decode/{}/{}", hex::encode(d_addr), ys.len()), || {
                    format!(
                        "pq: [dkr {}] {} openings do not decode yet ({e}); waiting for more",
                        short(d_addr),
                        ys.len()
                    )
                });
                return Ok(None);
            }
            Err(e) => bail!("masked openings from all {} old holders do not decode: {e}", ys.len()),
        };
        if !dec.disagreeing.is_empty() {
            wlog!(
                "pq: [dkr {}] masked openings from old slots {:?} disagree and were discarded",
                short(d_addr),
                dec.disagreeing
            );
        }
        Ok(Some(dec))
    }

    /// Persist new share `s_new` and its opening digest, digest first: if we crash after
    /// persisting the share, the digest is still there.
    async fn persist_new_share(
        &self,
        d_addr: &Addr,
        d: &PqDkrSession,
        ec: &Addr,
        s_new: &pilvi::Share,
        digest: &[u8; 32],
        openings: usize,
    ) -> Result<()> {
        self.store.put_scratch(ec, &digest_name(d_addr), digest).await?;
        self.store
            .put_share(&addr_hex(&d.original_session), ec, &encode_share_record(d_addr, s_new))
            .await
            .context("persist new share")?;
        wlog!(
            "pq: [dkr {}] new share persisted (epoch change {}, {} openings, Q_rho {:?})",
            short(d_addr),
            short(ec),
            openings,
            d.q_rho
        );
        Ok(())
    }

    /// New holder `k`: pull the masked opening of every old holder whose opening is not stored
    /// yet (stored under `open`, the epoch change of the key it was encrypted to), from all of
    /// them at once.
    async fn pull_openings(&self, d_addr: &Addr, d: &PqDkrSession, k: usize, open: &Addr) {
        join_all(d.current_nodes.iter().enumerate().map(|(i, old)| self.pull_opening(d_addr, d, k, open, i, old)))
            .await;
    }

    /// [`NodeContext::pull_openings`] for old holder `i`.
    async fn pull_opening(&self, d_addr: &Addr, d: &PqDkrSession, k: usize, open: &Addr, i: usize, old: &Addr) {
        let name = opening_name(d_addr, i as u64);
        match self.store.get_scratch(open, &name).await {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(e) => return wlog!("pq: [dkr {}] read stored opening {}: {:#}", short(d_addr), i, e),
        }
        let endpoint = match d.old_endpoint(i) {
            Ok(e) => e,
            Err(e) => return wlog!("pq: [dkr {}] opening {}: {:#}", short(d_addr), i, e),
        };
        self.pull(old, &endpoint, MsgKind::Opening, d_addr, i as u64, k as u64, |body| async move {
            let y = self.verify_opening(d_addr, d, i, k, open, &body).await?;
            self.store.put_scratch(open, &name, &y).await
        })
        .await;
    }
}
