// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! New holder. ACK only the new segment, pull the openings and persist the resulting share
//! before voting for its digest.

use super::super::super::chain::*;
use super::super::super::keys;
use super::super::super::runtime::Runtime;
use super::super::super::shares::{
    digest_name, encode_share_record, has_share_from, opening_name, opening_prefix, received_shares, short,
};
use super::super::super::transport::Backoff;
use super::super::super::types::{addr_hex, Addr, Segment};
use super::super::super::wire::{self, MsgKind};
use super::super::common::{retry, VssClients};
use super::{dealing_phase, erase_unused, opening_key, q_rho_sessions, scope, Instance};
use crate::wlog;
use anyhow::{anyhow, bail, Context, Result};
use futures::future::join_all;
use rand::RngCore;
use vss_common::{pke, pke_xwing};
use zeroize::Zeroizing;

pub(super) async fn run(inst: &Instance) {
    let dest = Destination { inst, backoff: Backoff::default() };
    let mut vss = VssClients::default();
    while retry("dkr destination", &inst.id, dest.advance(&mut vss).await).await {}
}

struct Destination<'a> {
    inst: &'a Instance,
    backoff: Backoff,
}

impl Destination<'_> {
    fn rt(&self) -> &Runtime {
        &self.inst.rt
    }

    async fn advance(&self, vss: &mut VssClients) -> Result<bool> {
        let (rt, id) = (self.rt(), self.inst.id);
        let d = rt.chain().pq_dkr(&id).await?;
        let Some(k) = d.new_nodes.iter().position(|a| *a == rt.me()) else { return Ok(true) };
        if rt.is_erased(&d.epoch_change) || d.state_code == DKR_STATE_FAIL {
            return Ok(true);
        }
        if d.state_code == DKR_STATE_DONE {
            // A restart after DONE can check a locally persisted digest, but must never pull
            // more openings or assemble a missing share.
            self.backoff.forget_session(&id);
            return self.new_share_persisted(&d, k).await;
        }
        if dealing_phase(d.state_code) {
            vss.discover(&self.inst.connect, scope(&d), &self.inst.pke_dk_hex, &d.vss_sessions, Some(Segment::New), None);
            return Ok(false);
        }
        if d.state_code != DKR_STATE_AWAIT_DIGESTS || rt.chain().now_micros().await? >= d.opening_deadline_micros {
            return Ok(false);
        }
        if vss.stop().await {
            erase_unused(rt, &d, Segment::New).await;
        }
        self.receive_share(&d, k).await
    }

    /// Once Q_ρ is frozen, pull the masked openings, assemble and persist
    /// `s'_k = x − Σ_{j∈Q_ρ} b_j(β'_k)`, post the opening digest.
    async fn receive_share(&self, d: &PqDkrSession, k: usize) -> Result<bool> {
        let (rt, d_addr, ec) = (self.rt(), &self.inst.id, &d.epoch_change);
        if has_share_from(rt, &addr_hex(&d.original_session), ec, d_addr).await? {
            return self.new_share_persisted(d, k).await;
        }
        let Some(open) = self.new_share_pending(d, k)? else { return Ok(true) };
        // Pull the masked openings still missing, from every old holder (protocols.md §6.6).
        self.pull_openings(d, k, &open).await;
        let Some((b, b_names)) = self.mask_shares(d, k).await? else { return Ok(false) };
        let names = rt.store().scratch_names(&open, &opening_prefix(d_addr)).await;
        let Some(dec) = self.decode_openings(d, &open, &names).await? else { return Ok(false) };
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
        if rt.chain().now_micros().await? >= d.opening_deadline_micros {
            return Ok(false);
        }
        self.persist_new_share(d, &s_new, &digest, names.len()).await?;
        drop(s_new);
        // Erase b_j(β'_k) and the received openings now that s'_k is persisted (x is gone).
        for (e, n) in &b_names {
            if let Err(err) = rt.store().delete_scratch(e, n).await {
                wlog!("pq: [dkr {}] erase {}: {:#}", short(d_addr), n, err);
            }
        }
        if let Err(e) = rt.store().delete_scratch_many(&open, &names).await {
            wlog!("pq: [dkr {}] erase openings: {:#}", short(d_addr), e);
        }
        self.backoff.forget_session(d_addr);
        if rt.chain().now_micros().await? < d.opening_deadline_micros {
            rt.chain().dkr_post_digest(d_addr, &digest).await?;
        }
        // A later read confirms the digest or observes DONE.
        Ok(false)
    }

    fn new_share_pending(&self, d: &PqDkrSession, k: usize) -> Result<Option<Addr>> {
        let d_addr = &self.inst.id;
        if d.new_holder_digests.get(k).is_some_and(|x| !x.is_empty()) {
            self.rt().warn_once(format!("dkr-lost/{}", hex::encode(d_addr)), || {
                format!("pq: [dkr {}] digest posted but no new share in the store (store lost?)", short(d_addr))
            });
            return Ok(None);
        }
        let Some(open) = opening_key(d, k)? else {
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
    async fn new_share_persisted(&self, d: &PqDkrSession, k: usize) -> Result<bool> {
        let (rt, d_addr, ec) = (self.rt(), &self.inst.id, &d.epoch_change);
        let dname = digest_name(d_addr);
        let posted = d.new_holder_digests.get(k).is_some_and(|x| !x.is_empty());
        if !posted && d.state_code == DKR_STATE_AWAIT_DIGESTS {
            let dg = rt
                .store()
                .get_scratch(ec, &dname)
                .await?
                .ok_or_else(|| anyhow!("new share persisted but its opening digest is missing"))?;
            let dg: [u8; 32] = dg.as_slice().try_into().map_err(|_| anyhow!("stored digest is not 32 bytes"))?;
            rt.chain().dkr_post_digest(d_addr, &dg).await?;
            return Ok(false);
        }
        if d.state_code == DKR_STATE_DONE {
            if let Some(dg) = rt.store().get_scratch(ec, &dname).await? {
                if dg.as_slice() != d.agreed_digest.as_slice() {
                    wlog!(
                        "pq: [dkr {}] WARNING: our opening digest differs from the agreed one; this node's new share is inconsistent",
                        short(d_addr)
                    );
                }
            }
        }
        if let Err(e) = rt.store().delete_scratch(ec, &dname).await {
            wlog!("pq: [dkr {}] erase digest: {:#}", short(d_addr), e);
        }
        Ok(true)
    }

    /// `b_j(β'_k)` for every j ∈ Q_ρ (read concurrently), with where each is stored; `None` while
    /// one is missing.
    #[allow(clippy::type_complexity)]
    async fn mask_shares(&self, d: &PqDkrSession, k: usize) -> Result<Option<(Vec<pilvi::Share>, Vec<(Addr, String)>)>> {
        let (rt, d_addr) = (self.rt(), &self.inst.id);
        let (sc, pos) = (scope(d), d.current_nodes.len() + k);
        let mut b = Vec::with_capacity(d.q_rho.len());
        let mut b_names = Vec::with_capacity(d.q_rho.len());
        for (&j, (v, s)) in d.q_rho.iter().zip(received_shares(rt, &sc, &q_rho_sessions(d), pos).await?) {
            let Some(s) = s else {
                rt.warn_once(format!("dkr-b/{}/{}", hex::encode(d_addr), j), || {
                    format!("pq: [dkr {}] waiting for b_{}(β'_{}) (not stored, not revealed)", short(d_addr), j, k)
                });
                return Ok(None);
            };
            b.push(s);
            if let Some(slot) = sc.slot(&v, pos)? {
                b_names.push(slot);
            }
        }
        Ok(Some((b, b_names)))
    }

    /// RS-decode `x = r + ρ` from the masked openings stored under `names` (protocols.md §6.4).
    /// `None` while too few have arrived or they do not decode yet.
    async fn decode_openings(&self, d: &PqDkrSession, open: &Addr, names: &[String]) -> Result<Option<pilvi::DecodedOpening>> {
        let (rt, d_addr) = (self.rt(), &self.inst.id);
        let (n_old, t) = (d.current_nodes.len(), d.current_threshold as usize);
        let f = t.saturating_sub(1);
        let mut ys = Vec::with_capacity(names.len());
        for name in names {
            if let Some(bytes) = rt.store().get_scratch(open, name).await? {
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
                rt.warn_once(format!("dkr-decode/{}/{}", hex::encode(d_addr), ys.len()), || {
                    format!("pq: [dkr {}] {} openings do not decode yet ({e}); waiting for more", short(d_addr), ys.len())
                });
                return Ok(None);
            }
            Err(e) => bail!("masked openings from all {} old holders do not decode: {e}", ys.len()),
        };
        if !dec.disagreeing.is_empty() {
            wlog!("pq: [dkr {}] masked openings from old slots {:?} disagree and were discarded", short(d_addr), dec.disagreeing);
        }
        Ok(Some(dec))
    }

    /// Persist new share `s_new` and its opening digest, digest first: if we crash after
    /// persisting the share, the digest is still there.
    async fn persist_new_share(&self, d: &PqDkrSession, s_new: &pilvi::Share, digest: &[u8; 32], openings: usize) -> Result<()> {
        let (rt, d_addr, ec) = (self.rt(), &self.inst.id, &d.epoch_change);
        rt.store().put_scratch(ec, &digest_name(d_addr), digest).await?;
        rt.store()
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
    async fn pull_openings(&self, d: &PqDkrSession, k: usize, open: &Addr) {
        join_all(d.current_nodes.iter().enumerate().map(|(i, old)| self.pull_opening(d, k, open, i, old))).await;
    }

    /// [`Destination::pull_openings`] for old holder `i`.
    async fn pull_opening(&self, d: &PqDkrSession, k: usize, open: &Addr, i: usize, old: &Addr) {
        let (rt, d_addr) = (self.rt(), &self.inst.id);
        let name = opening_name(d_addr, i as u64);
        match rt.store().get_scratch(open, &name).await {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(e) => return wlog!("pq: [dkr {}] read stored opening {}: {:#}", short(d_addr), i, e),
        }
        let endpoint = match d.old_endpoint(i) {
            Ok(e) => e,
            Err(e) => return wlog!("pq: [dkr {}] opening {}: {:#}", short(d_addr), i, e),
        };
        rt.pull(&self.backoff, old, &endpoint, MsgKind::Opening, d_addr, i as u64, k as u64, |body| async move {
            let y = self.verify_opening(d, i, k, open, &body).await?;
            rt.store().put_scratch(open, &name, &y).await
        })
        .await;
    }

    /// The decryption key for what `info` (the key a session of this DKR lists for this node) is
    /// sent: the one given, or the one this node's seed of the DKR's epoch change derives,
    /// checked against the key the session lists.
    async fn holder_dk(&self, open: &Addr, info: &HolderInfo) -> Result<pke_xwing::DecryptionKey> {
        let dk = keys::resolve_dk(self.rt().store(), open, self.inst.pke_dk_hex.as_deref())
            .await?
            .ok_or_else(|| anyhow!("no epoch seed for epoch change {}", addr_hex(open)))?;
        keys::check_listed_key(&dk, info)?;
        Ok(dk)
    }

    /// Check a pulled masked opening from old holder `i` to this node (new holder `k`): sender
    /// signature against its on-chain key, sender and recipient positions, the pinned key's epoch
    /// change `open`, X-Wing decryption, opening index. Returns the opening (pilvi kind 0x03
    /// bytes).
    async fn verify_opening(&self, d: &PqDkrSession, i: usize, k: usize, open: &Addr, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (rt, d_addr) = (self.rt(), &self.inst.id);
        let m = wire::decode_opening(body)?;
        let me = rt.me();
        if m.dkr_session != *d_addr || m.sender_pos != i as u64 || m.recipient != me || m.recipient_pos != k as u64 {
            bail!("opening is for another session, sender slot or recipient");
        }
        if d.current_nodes.get(i) != Some(&m.sender) {
            bail!("sender is not the old holder at sender_pos");
        }
        if d.new_nodes.get(k) != Some(&me) {
            bail!("recipient_pos is not this node's new-committee index");
        }
        let auth = rt.chain().auth_key(&m.sender).await.context("sender account")?;
        m.verify_signature(&auth)?;
        if m.recipient_epoch_change != *open {
            bail!("opening for the key of epoch change {}, pinned {}", addr_hex(&m.recipient_epoch_change), addr_hex(open));
        }
        let ct = match bcs::from_bytes::<pke::Ciphertext>(&m.ct) {
            Ok(pke::Ciphertext::XWing(c)) => c,
            _ => bail!("not a BCS X-Wing ciphertext"),
        };
        let info = d.new_infos[k].as_ref().ok_or_else(|| anyhow!("new holder {k} has no key"))?;
        let dk = self.holder_dk(open, info).await?;
        let pt = Zeroizing::new(
            pke_xwing::decrypt(&dk, &ct, &wire::opening_ad(d_addr, m.sender_pos, m.recipient_pos))
                .map_err(|e| anyhow!("decryption: {e:#}"))?,
        );
        let y = pilvi::deserialize_masked_opening(&pt).map_err(|e| anyhow!("masked opening: {e}"))?;
        if y.index() as usize != i {
            bail!("masked opening index does not match sender_pos");
        }
        Ok(pt)
    }
}
