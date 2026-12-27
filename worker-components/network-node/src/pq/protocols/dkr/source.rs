// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Old holder. Drive dealing, ACK the old segment, prepare the masked opening and serve it to
//! the new holders that pull it.

use super::super::super::chain::*;
use super::super::super::runtime::{forbidden, gone, internal, not_ready, rejected, Connect, PullHandler, Runtime, ServeResult};
use super::super::super::shares::{decode_share_record, has_share_from, received_shares, short};
use super::super::super::types::{addr_hex, Addr, Segment};
use super::super::super::wire::{self, MsgKind, OpeningMsg, PullRequest};
use super::super::common::{phase_expired, retry, should_touch, VssClients};
use super::{dealing_phase, erase_unused, may_serve_masked_opening, old_fault_bound, opening_key, q_rho_acks, q_rho_sessions, scope, Instance};
use crate::wlog;
use anyhow::{anyhow, bail, Result};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use vss_common::{pke, pke_xwing};
use zeroize::Zeroizing;

pub(super) async fn run(inst: &Instance, d: &PqDkrSession) {
    let rt = &inst.rt;
    let source = Arc::new(Source {
        rt: rt.clone(),
        id: inst.id,
        connect: inst.connect.clone(),
        pke_dk_hex: inst.pke_dk_hex.clone(),
        masked: Mutex::new(None),
        opening_msgs: Mutex::new(HashMap::new()),
    });
    rt.register(MsgKind::Opening, inst.id, scope(d), source.clone());
    let mut vss = VssClients::default();
    while retry("dkr source", &inst.id, source.advance(&mut vss).await).await {}
}

struct Source {
    rt: Arc<Runtime>,
    id: Addr,
    connect: Connect,
    pke_dk_hex: Option<String>,
    /// `y_i`, serialized (a cache; regenerated from the old share and the Q_ρ shares).
    masked: Mutex<Option<Arc<Zeroizing<Vec<u8>>>>>,
    /// The signed, encrypted opening message per new holder (a cache).
    opening_msgs: Mutex<HashMap<u64, Arc<Vec<u8>>>>,
}

impl Source {
    async fn advance(&self, vss: &mut VssClients) -> Result<bool> {
        let (rt, id) = (&self.rt, self.id);
        let mut d = rt.chain().pq_dkr(&id).await?;
        let Some(i) = d.current_nodes.iter().position(|a| *a == rt.me()) else { return Ok(true) };
        let old = d.old_epoch_change;
        if rt.is_erased(&d.epoch_change) || matches!(d.state_code, DKR_STATE_DONE | DKR_STATE_FAIL) {
            self.drop_caches();
            return Ok(true);
        }
        if dealing_phase(d.state_code) {
            // The old share can arrive late. Start its dealer only once the producing session
            // has been checked against the store.
            let can_deal = has_share_from(rt, &addr_hex(&d.original_session), &old, &d.previous_session).await?;
            self.discover(vss, &d, i, can_deal);
            if should_touch(d.state_code == DKR_STATE_START_VSSS, Some(i), d.current_nodes.len())
                || phase_expired(rt, d.state_code == DKR_STATE_VSS_IN_PROGRESS, |now| d.dealing_phase_expired(now)).await
            {
                rt.chain().touch_pq_dkr(&id).await?;
                d = rt.chain().pq_dkr(&id).await?;
                if dealing_phase(d.state_code) {
                    self.discover(vss, &d, i, can_deal);
                }
            }
        }
        if d.state_code != DKR_STATE_AWAIT_DIGESTS {
            return Ok(matches!(d.state_code, DKR_STATE_DONE | DKR_STATE_FAIL));
        }
        if rt.chain().now_micros().await? >= d.opening_deadline_micros {
            self.drop_caches();
            rt.chain().touch_pq_dkr(&id).await?;
            return Ok(false);
        }
        if vss.stop().await {
            erase_unused(rt, &d, Segment::Old).await;
            // Warm the cache once. A pull can also generate the opening on demand.
            if has_share_from(rt, &addr_hex(&d.original_session), &old, &d.previous_session).await? {
                self.prepare_opening(&d, i).await?;
            }
        }
        // A prepared (or withheld) opening does not end our timeout duty.
        Ok(false)
    }

    fn discover(&self, vss: &mut VssClients, d: &PqDkrSession, i: usize, can_deal: bool) {
        let dealer = if can_deal { d.vss_sessions.get(i).copied() } else { None };
        vss.discover(&self.connect, scope(d), &self.pke_dk_hex, &d.vss_sessions, Some(Segment::Old), dealer);
    }

    fn drop_caches(&self) {
        *self.masked.lock().unwrap() = None;
        self.opening_msgs.lock().unwrap().clear();
    }

    /// Once Q_ρ is frozen, prepare `y_i` so pulls are answered quickly (and log what is still
    /// missing). Serving itself is [`PullHandler::handle`].
    async fn prepare_opening(&self, d: &PqDkrSession, i: usize) -> Result<()> {
        let acked = q_rho_acks(&self.rt, d, i).await?;
        let f = old_fault_bound(d);
        if !may_serve_masked_opening(acked, f) {
            wlog!(
                "pq: [dkr {}] old holder {}: ACKed only {} of the {} Q_ρ sessions (needs f + 1 = {}), the others \
                 revealed a_j(β_{}) publicly, so y_{} could expose s_{}; withholding the masked opening",
                short(&self.id),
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
        self.masked_opening(d, i).await?;
        Ok(())
    }

    /// y_i = s_i + ρ_i with ρ_i = Σ_{j∈Q_ρ} a_j(β_i), serialized (pilvi kind 0x03). ρ_i and
    /// s_i only live in this function; `None` while a Q_ρ contribution is still missing. `s_i`
    /// is read under the DKR's old epoch change.
    async fn masked_opening(&self, d: &PqDkrSession, i: usize) -> Result<Option<Arc<Zeroizing<Vec<u8>>>>> {
        if let Some(y) = self.masked.lock().unwrap().as_ref() {
            return Ok(Some(y.clone()));
        }
        let (rt, old) = (&self.rt, d.old_epoch_change);
        let kid = addr_hex(&d.original_session);
        let raw = rt
            .store()
            .get_share(&kid, &old)
            .await?
            .ok_or_else(|| anyhow!("no share of {kid} under epoch change {}", addr_hex(&old)))?;
        let (from, s_i) = decode_share_record(&raw)?;
        drop(raw);
        if from != d.previous_session {
            bail!(
                "stored share of {kid} under epoch change {} was produced by {}, but this DKR reshares {}",
                addr_hex(&old),
                addr_hex(&from),
                addr_hex(&d.previous_session)
            );
        }
        if s_i.index() as usize != i {
            bail!("stored share has index {} but this node is old holder {}", s_i.index(), i);
        }
        let mut a = Vec::with_capacity(d.q_rho.len());
        for (&j, (_, s)) in d.q_rho.iter().zip(received_shares(rt, &scope(d), &q_rho_sessions(d), i).await?) {
            let Some(s) = s else {
                rt.warn_once(format!("dkr-a/{}/{}", hex::encode(self.id), j), || {
                    format!("pq: [dkr {}] waiting for a_{}(β_{}) (not stored, not revealed)", short(&self.id), j, i)
                });
                return Ok(None);
            };
            a.push(s);
        }
        let rho = pilvi::aggregate(&a).map_err(|e| anyhow!("pilvi aggregate: {e}"))?;
        drop(a);
        let y = pilvi::masked_opening(&rho, &s_i).map_err(|e| anyhow!("pilvi masked_opening: {e}"))?;
        drop(rho);
        drop(s_i);
        let bytes = Arc::new(Zeroizing::new(pilvi::serialize_masked_opening(&y)));
        *self.masked.lock().unwrap() = Some(bytes.clone());
        Ok(Some(bytes))
    }

    /// The signed, X-Wing-encrypted opening message to new holder `k` (cached per recipient).
    async fn opening_msg(&self, d: &PqDkrSession, y: &[u8], i: usize, k: usize) -> Result<Arc<Vec<u8>>> {
        if let Some(b) = self.opening_msgs.lock().unwrap().get(&(k as u64)) {
            return Ok(b.clone());
        }
        let to = d.new_nodes[k];
        let pin = opening_key(d, k)?.ok_or_else(|| anyhow!("new holder {k} has no key"))?;
        let ek = d.new_infos[k].as_ref().ok_or_else(|| anyhow!("new holder {k} has no key"))?.xwing_key()?;
        let ct = pke_xwing::encrypt(&ek, y, &wire::opening_ad(&self.id, i as u64, k as u64))?;
        let ct_bytes = bcs::to_bytes(&pke::Ciphertext::XWing(ct))?;
        let msg = OpeningMsg::signed(self.rt.sk(), self.id, self.rt.me(), i as u64, to, k as u64, pin, ct_bytes);
        let body = Arc::new(wire::encode(&msg));
        self.opening_msgs.lock().unwrap().insert(k as u64, body.clone());
        Ok(body)
    }
}

#[async_trait::async_trait]
impl PullHandler for Source {
    /// This node's masked opening (as old holder `i`) for new holder `k = requester_pos`, signed
    /// and encrypted to the key the session lists for `k`. Old share retention does not extend
    /// the opening window.
    async fn handle(&self, rt: &Runtime, r: &PullRequest) -> ServeResult {
        let d = rt.chain().pq_dkr(&r.session).await.map_err(|e| not_ready(format!("pq_dkr session not readable: {e:#}")))?;
        if rt.is_erased(&d.epoch_change) {
            return Err(gone("the epoch change's material was erased"));
        }
        let me = rt.me();
        let i = d.current_nodes.iter().position(|a| *a == me).ok_or_else(|| rejected("this node is not an old holder"))?;
        let k = usize::try_from(r.requester_pos).map_err(rejected)?;
        if d.new_nodes.get(k) != Some(&r.requester) {
            return Err(forbidden("the requester is not the new holder at that index"));
        }
        if matches!(d.state_code, DKR_STATE_DONE | DKR_STATE_FAIL) {
            self.drop_caches();
            return Err(gone("DKR session closed"));
        }
        if d.state_code != DKR_STATE_AWAIT_DIGESTS {
            return Err(not_ready("Q_rho not frozen yet"));
        }
        if rt.chain().now_micros().await.map_err(internal)? >= d.opening_deadline_micros {
            self.drop_caches();
            return Err(gone("DKR opening window closed"));
        }
        if opening_key(&d, k).map_err(rejected)?.is_none() {
            return Err(gone("this new holder has no key in the attempt's key set"));
        }
        if !rt.store().share_ids(&d.old_epoch_change).await.contains(&addr_hex(&d.original_session)) {
            self.drop_caches();
            return Err(gone("old share erased"));
        }
        let acked = q_rho_acks(rt, &d, i).await.map_err(internal)?;
        let f = old_fault_bound(&d);
        if !may_serve_masked_opening(acked, f) {
            return Err(gone(format!(
                "masked opening withheld: this old holder ACKed only {acked} of the {} Q_rho sessions (needs f + 1 = {})",
                d.q_rho.len(),
                f + 1
            )));
        }
        let y = self
            .masked_opening(&d, i)
            .await
            .map_err(internal)?
            .ok_or_else(|| not_ready("a Q_rho contribution is still missing"))?;
        let body = self.opening_msg(&d, &y, i, k).await.map_err(internal)?;
        // Recheck after generating a potentially expensive response.
        if rt.chain().now_micros().await.map_err(internal)? >= d.opening_deadline_micros
            || rt.chain().pq_dkr(&r.session).await.map_err(internal)?.state_code != DKR_STATE_AWAIT_DIGESTS
        {
            self.drop_caches();
            return Err(gone("DKR opening window closed"));
        }
        Ok(body.to_vec())
    }
}
