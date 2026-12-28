// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The VSS holder (protocols §6.1, §6.6), of a single or a dual session. It needs a `pq_vss`
//! session, an account and the decryption key the session lists for it; everything else it reads
//! from the session: which positions the account holds (in a dual session, one per committee the
//! account is in), the dealer and its endpoint, the commitments. For each position it pulls the
//! position's ciphertext from the dealer once the commitment is on chain, decrypts it, verifies it
//! against the commitments, stores the share, and only then ACKs.
//!
//! [`RunConfig`] is the flat configuration of `network-node pq-vss-recipient`: the flags of
//! `vss-recipient run` of the v5 stack, except that the shares are not on chain (the holder keeps
//! what it receives in a state store). A DKG or DKR starts one holder per VSS session the same way.

use super::super::chain::{PqChain, PqVssSession, VSS_STATE_DEALER_COMMIT, VSS_STATE_RECIPIENT_ACK, VSS_STATE_SUCCESS};
use super::super::keys;
use super::super::chain::AptosPqChain;
use super::super::pull::{self, Backoff};
use super::super::shares::{revealed_share, short, vss_item, Tags};
use super::super::types::{addr_hex, parse_addr, Addr, VssLayout};
use super::super::vss::{CommitView, PilviVss, VssParams};
use super::super::wire::{self, MsgKind};
use super::common::{until_shutdown, Connect, POLL_INTERVAL};
use crate::wlog;
use ace_state_store::{PqState, Role};
use anyhow::{anyhow, bail, Context, Result};
use std::sync::Arc;
use tokio::sync::oneshot;
use vss_common::{normalize_account_addr, pke, pke_xwing};

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub connect: Connect,
    pub vss_session: String,
    /// The wire form of the decryption key (`pke.DecryptionKey.toBytes()`, X-Wing), hex.
    pub pke_dk_hex: String,
    /// What the maintainer erases the holder's shares by ([`Tags`]): `tag` for a single session
    /// and the second segment of a dual one, `old_tag` for the first segment of a dual one.
    pub tag: Option<String>,
    pub old_tag: Option<String>,
}

/// Run the holder of `cfg.vss_session` until every position this account holds is ACKed (or the
/// session is over), or until `shutdown_rx` fires.
pub async fn run(cfg: RunConfig, shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
    let (chain, store) = (cfg.connect.chain()?, cfg.connect.store().await?);
    let session = parse_addr(&normalize_account_addr(&cfg.vss_session))?;
    let dk = keys::xwing_dk_from_wire_hex(&cfg.pke_dk_hex)?;
    wlog!("vss-recipient: starting (account={} session={})", cfg.connect.account_addr, addr_hex(&session));
    let tags = Tags { new: cfg.tag.clone(), old: cfg.old_tag.clone() };
    let holder = Holder { chain, store, session, tags, dk, backoff: Backoff::default() };
    until_shutdown(shutdown_rx, false, holder.poll()).await
}

struct Holder {
    chain: Arc<AptosPqChain>,
    store: Arc<PqState>,
    session: Addr,
    tags: Tags,
    /// The decryption key of the key the session lists for this node.
    dk: pke_xwing::DecryptionKey,
    backoff: Backoff,
}

impl Holder {
    /// Poll the session until this node's positions are done.
    async fn poll(&self) -> Result<()> {
        loop {
            self.chain.refresh_versions().await;
            match self.advance().await {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => wlog!("pq: [vss recipient {}] {:#}", short(&self.session), e),
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    /// One step. `true`: nothing is left to do.
    async fn advance(&self) -> Result<bool> {
        let v = self.chain.pq_vss(&self.session).await?;
        let mine = v.positions_of(&self.chain.me());
        if mine.is_empty() {
            bail!("this node holds no position of the VSS session");
        }
        if v.is_terminal() {
            return self.finish(&v, &mine).await;
        }
        match v.s.state_code {
            VSS_STATE_DEALER_COMMIT => Ok(false),
            VSS_STATE_RECIPIENT_ACK => {
                let mut done = true;
                for &p in &mine {
                    done &= self.ack_position(&v, p).await?;
                }
                Ok(done)
            }
            _ => Ok(true),
        }
    }

    /// The session is over. If the dealer revealed one of our positions publicly, keep the share
    /// that opening gives.
    async fn finish(&self, v: &PqVssSession, mine: &[usize]) -> Result<bool> {
        if v.s.state_code != VSS_STATE_SUCCESS {
            return Ok(true);
        }
        for &p in mine {
            if !v.s.reveal_verified.get(p).copied().unwrap_or(false) {
                continue;
            }
            let Some((role, tag)) = self.tags.holder_slot(v, p)? else { continue };
            if self.store.get_item(role, &v.addr, &vss_item(p)).await?.is_some() {
                continue;
            }
            let share = revealed_share(self.chain.as_ref(), v, p).await?;
            self.store.put_item(role, &v.addr, tag, &vss_item(p), &pilvi::serialize_share(&share)).await?;
            wlog!("pq: [vss {}] position {p} recovered from the public reveal", short(&v.addr));
        }
        Ok(true)
    }

    /// Position `p`: pull its ciphertext from the dealer unless the share is stored, verify,
    /// store, ACK. `true` once nothing is left to do for it.
    async fn ack_position(&self, v: &PqVssSession, p: usize) -> Result<bool> {
        if v.s.share_holder_acks[p] {
            return Ok(true);
        }
        // A real read, not the manifest: an ACK must mean "stored". A position without a key
        // gets no ciphertext and never ACKs.
        let Some((role, tag)) = self.tags.holder_slot(v, p)? else { return Ok(true) };
        let stored = self.store.get_item(role, &v.addr, &vss_item(p)).await?.is_some() || self.pull_dealing(v, p, role, tag).await?;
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

    /// One pull of position `p`'s ciphertext unless it is backing off; `true` = stored now.
    async fn pull_dealing(&self, v: &PqVssSession, p: usize, role: Role, tag: Option<&str>) -> Result<bool> {
        let endpoint = self.chain.endpoint_of(&v.s.dealer).await?;
        Ok(pull::pull(&self.backoff, &endpoint, MsgKind::Dealing, &v.addr, p as u64, |body| async move {
            let share = self.verify_dealing(v, p, &body)?;
            self.store.put_item(role, &v.addr, tag, &vss_item(p), &pilvi::serialize_share(&share)).await
        })
        .await)
    }

    /// Check a pulled dealing for position `p` of `v` and decrypt and verify it: digest against
    /// the chain, X-Wing under the key the session lists, Π_LA against the commitments and
    /// `z_hash`.
    fn verify_dealing(&self, v: &PqVssSession, p: usize, body: &[u8]) -> Result<pilvi::Share> {
        let m = wire::decode_dealing(body)?;
        if m.vss_session != v.addr || m.position != p as u64 {
            bail!("dealing is for another session or position");
        }
        let info = v.s.holder_infos.get(p).ok_or_else(|| anyhow!("position {p} out of range"))?;
        let Some(info) = info else { bail!("this position has no key and receives no dealing") };
        if v.s.ct_digests.get(p).map(|d| d.as_slice()) != Some(&wire::sha3(&m.ct)[..]) {
            bail!("ciphertext digest does not match the on-chain ct_digest");
        }
        let ct = match bcs::from_bytes::<pke::Ciphertext>(&m.ct) {
            Ok(pke::Ciphertext::XWing(c)) => c,
            _ => bail!("not a BCS X-Wing ciphertext"),
        };
        keys::check_listed_key(&self.dk, info)?;
        let pt = zeroize::Zeroizing::new(
            pke_xwing::decrypt(&self.dk, &ct, &keys::dealing_ad(&v.addr, m.position)).map_err(|e| anyhow!("decryption: {e:#}"))?,
        );
        let commitments = v.commitments32()?;
        let z_hash = v.z_hash32()?;
        let view = CommitView { commitments: &commitments, z_hash: &z_hash };
        PilviVss
            .verify(&VssParams { session: v.addr, layout: v.layout }, p, &pt, &view)
            .map_err(|e| anyhow!("VSS verification failed: {e:#}"))
    }
}
