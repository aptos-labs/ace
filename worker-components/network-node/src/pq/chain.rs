// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Chain bindings for the PQ flows: `ace::pq_share_key`, `ace::pq_vss`, `ace::pq_dkg`,
//! `ace::pq_dkr`, the `ace::epoch_change` attempt views and `network::pq_attempt_erasable`
//! (formats in wire-formats §11).
//!
//! [`PqChain`] is bound to one signer (this node's account). [`AptosPqChain`] implements it over
//! the Aptos REST API with the same submission path as the v5 workers
//! (`vss_common::AptosRpc::submit_txn`, orderless transactions, optional gas station). The
//! in-process tests implement it with a simulator.

use super::types::{addr_hex, parse_addr, Addr, VssLayout};
use super::vss::Reveal;
use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use vss_common::{pke, pke_xwing, AptosRpc, TxnArg};

// ── State codes (must match the Move constants) ──────────────────────────────

pub const VSS_STATE_DEALER_COMMIT: u8 = 0;
pub const VSS_STATE_RECIPIENT_ACK: u8 = 2;
pub const VSS_STATE_DEALER_REVEAL: u8 = 3;
pub const VSS_STATE_SUCCESS: u8 = 4;
pub const VSS_STATE_FAILED: u8 = 5;
pub const VSS_STATE_CANCELLED: u8 = 6;

pub const DKG_STATE_START_VSSS: u8 = 0;
pub const DKG_STATE_VSS_IN_PROGRESS: u8 = 1;
pub const DKG_STATE_DONE: u8 = 2;
pub const DKG_STATE_FAIL: u8 = 3;

pub const DKR_STATE_START_VSSS: u8 = 0;
pub const DKR_STATE_VSS_IN_PROGRESS: u8 = 1;
pub const DKR_STATE_DONE: u8 = 2;
pub const DKR_STATE_FAIL: u8 = 3;
pub const DKR_STATE_AWAIT_DIGESTS: u8 = 4;

/// `pq_vss::ACK_WINDOW_MICROS` (5 minutes; the reasoning is in `pq_vss`).
pub const ACK_WINDOW_MICROS: u64 = 300_000_000;
/// `pq_vss::DEALING_PHASE_MICROS` (20 minutes): `pq_dkg` / `pq_dkr` close their dealing phase
/// at the latest this long after `vss_start_micros`.
pub const DEALING_PHASE_MICROS: u64 = 1_200_000_000;
/// `pq_vss::MAX_ELEMENTS_PER_TX`.
pub const MAX_ELEMENTS_PER_TX: usize = 5;

// ── Decoded on-chain state ───────────────────────────────────────────────────

/// BCS of `pq_vss::Session` (wire-formats §11.5).
#[derive(Clone, Debug, Deserialize)]
pub struct PqVssSessionBcs {
    pub dealer: Addr,
    pub share_holders: Vec<Addr>,
    pub threshold: u64,
    /// Per position, the epoch change whose key of `share_holders[p]` the position's ciphertext
    /// is encrypted to (the key set's pin); `None`: the holder has no key in the attempt's key
    /// set (no ciphertext, no ACK; served by the reveal path).
    pub recipient_keys: Vec<Option<Addr>>,
    pub state_code: u8,
    pub deal_time_micros: u64,
    pub commitments: Vec<Vec<u8>>,
    pub ct_digests: Vec<Vec<u8>>,
    pub challenge_seed: Vec<u8>,
    pub z_hash: Vec<u8>,
    pub share_holder_acks: Vec<bool>,
    pub reveal_verified: Vec<bool>,
}

/// A `pq_vss` session plus its layout (dual sessions read `dual_layout`).
#[derive(Clone, Debug)]
pub struct PqVssSession {
    pub addr: Addr,
    pub layout: VssLayout,
    pub s: PqVssSessionBcs,
}

impl PqVssSession {
    pub fn is_terminal(&self) -> bool {
        matches!(self.s.state_code, VSS_STATE_SUCCESS | VSS_STATE_FAILED | VSS_STATE_CANCELLED)
    }

    /// Global positions held by `who` (two in a dual session if it is in both committees).
    pub fn positions_of(&self, who: &Addr) -> Vec<usize> {
        self.s
            .share_holders
            .iter()
            .enumerate()
            .filter(|(_, a)| *a == who)
            .map(|(p, _)| p)
            .collect()
    }

    pub fn commitments32(&self) -> Result<Vec<[u8; 32]>> {
        self.s
            .commitments
            .iter()
            .map(|c| c.as_slice().try_into().map_err(|_| anyhow!("commitment is not 32 bytes")))
            .collect()
    }

    pub fn z_hash32(&self) -> Result<[u8; 32]> {
        self.s.z_hash.as_slice().try_into().map_err(|_| anyhow!("z_hash is not 32 bytes"))
    }
}

/// BCS of `pq_dkg::Session`.
#[derive(Clone, Debug, Deserialize)]
pub struct PqDkgSession {
    pub caller: Addr,
    pub workers: Vec<Addr>,
    pub threshold: u64,
    pub expected_usage: u64,
    pub note: String,
    pub state: u8,
    pub vss_sessions: Vec<Addr>,
    pub qualified: Vec<bool>,
    /// The epoch-change id of the attempt that created the session (the address of its
    /// `epoch_change` session); the output share is stored under it.
    pub epoch_change: Addr,
    /// `worker_keys[i]`: what every VSS session pins for `workers[i]`: `Some(epoch_change)`, or
    /// `None` if the worker has no key in the attempt's key set.
    pub worker_keys: Vec<Option<Addr>>,
    /// Start of the dealing phase (the move to VSS_IN_PROGRESS); 0 before.
    pub vss_start_micros: u64,
}

impl PqDkgSession {
    /// The dealing phase is running and its deadline has passed at `now`: a `touch` closes it.
    pub fn dealing_phase_expired(&self, now: u64) -> bool {
        self.state == DKG_STATE_VSS_IN_PROGRESS && now >= self.vss_start_micros.saturating_add(DEALING_PHASE_MICROS)
    }
}

/// BCS of `pq_dkr::Session` (wire-formats §11.6).
#[derive(Clone, Debug, Deserialize)]
pub struct PqDkrSession {
    pub caller: Addr,
    pub original_session: Addr,
    pub previous_session: Addr,
    pub expected_usage: u64,
    pub note: String,
    pub current_nodes: Vec<Addr>,
    pub current_threshold: u64,
    pub new_nodes: Vec<Addr>,
    pub new_threshold: u64,
    pub state_code: u8,
    pub vss_sessions: Vec<Addr>,
    pub q_rho: Vec<u64>,
    pub new_holder_digests: Vec<Vec<u8>>,
    pub agreed_digest: Vec<u8>,
    /// The attempt's epoch-change id (as for [`PqDkgSession::epoch_change`]).
    pub epoch_change: Addr,
    /// Pins of `current_nodes` / `new_nodes` in every dual session (as for
    /// [`PqDkgSession::worker_keys`]).
    pub old_keys: Vec<Option<Addr>>,
    pub new_keys: Vec<Option<Addr>>,
    /// Start of the dealing phase (the move to VSS_IN_PROGRESS); 0 before.
    pub vss_start_micros: u64,
}

impl PqDkrSession {
    /// Q_ρ is frozen (it then holds at least n − f sessions, so it is never empty).
    pub fn frozen(&self) -> bool {
        !self.q_rho.is_empty()
    }

    /// As [`PqDkgSession::dealing_phase_expired`].
    pub fn dealing_phase_expired(&self, now: u64) -> bool {
        self.state_code == DKR_STATE_VSS_IN_PROGRESS && now >= self.vss_start_micros.saturating_add(DEALING_PHASE_MICROS)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    PqDkg,
    PqDkr,
    /// Not a PQ session (a v5 `dkg` / `dkr`, or nothing).
    Other,
}

/// Views and transactions the PQ flows need. Transactions are signed by [`PqChain::me`].
#[async_trait::async_trait]
pub trait PqChain: Send + Sync {
    /// This node's account address.
    fn me(&self) -> Addr;

    /// Current ledger timestamp (µs), to compare against `deal_time_micros`.
    async fn now_micros(&self) -> Result<u64>;
    /// The account's authentication key (to authenticate signed P2P messages).
    async fn auth_key(&self, account: &Addr) -> Result<[u8; 32]>;
    /// `worker_config::get_endpoint`, if registered.
    async fn endpoint(&self, worker: &Addr) -> Result<Option<String>>;

    /// `pq_share_key::get_all_keys_bcs`: `(epoch_change, ek)` in registration order.
    async fn share_keys(&self, worker: &Addr) -> Result<Vec<(Addr, pke_xwing::EncryptionKey)>>;
    /// `pq_share_key::get_key_bcs(worker, epoch_change)`.
    async fn share_key(&self, worker: &Addr, epoch_change: &Addr) -> Result<pke_xwing::EncryptionKey>;
    /// `pq_share_key::register(epoch_change, ek)`.
    async fn register_share_key(&self, epoch_change: &Addr, ek: &pke_xwing::EncryptionKey) -> Result<()>;

    /// Whether `addr` is a `pq_dkg` / `pq_dkr` session.
    async fn session_kind(&self, addr: &Addr) -> Result<SessionKind>;
    /// `epoch_change::Session` → `(dkrs, dkgs)`.
    async fn epoch_change_subsessions(&self, epoch_change: &Addr) -> Result<(Vec<Addr>, Vec<Addr>)>;
    /// `network::pq_attempt_erasable(epoch_change)`: the attempt FAILED, or it reached DONE and is
    /// none of `network::pq_epoch_changes()` (current, previous, pending); `false` for an address
    /// that is not an `epoch_change` session. One atomic view, and once `true` it stays `true`,
    /// so a lagging read never says `true` too early.
    async fn attempt_erasable(&self, epoch_change: &Addr) -> Result<bool>;
    /// `epoch_change::pq_needs_key(epoch_change, me)`: this node must register a key for the
    /// attempt (it is in `nxt_nodes`, or in `cur_nodes` and a PQ secret is reshared).
    async fn epoch_change_needs_key(&self, epoch_change: &Addr) -> Result<bool>;
    async fn pq_dkg(&self, addr: &Addr) -> Result<PqDkgSession>;
    async fn pq_dkr(&self, addr: &Addr) -> Result<PqDkrSession>;
    async fn pq_vss(&self, addr: &Addr) -> Result<PqVssSession>;
    /// `num_z_uploaded`.
    async fn vss_num_z_uploaded(&self, vss: &Addr) -> Result<u64>;
    /// z as uploaded on the reveal path (`get_z_element` for every uploaded element).
    async fn vss_z(&self, vss: &Addr) -> Result<Vec<Vec<u64>>>;
    /// Number of elements of `position`'s opening already revealed (they are revealed in order).
    async fn vss_reveal_progress(&self, vss: &Addr, position: u64) -> Result<u64>;
    /// A verified reveal (`reveal_verified[position]`).
    async fn vss_revealed_opening(&self, vss: &Addr, position: u64) -> Result<Reveal>;

    /// `pq_dkg::touch_entry`.
    async fn touch_pq_dkg(&self, dkg: &Addr) -> Result<()>;
    /// `pq_dkr::touch_entry`.
    async fn touch_pq_dkr(&self, dkr: &Addr) -> Result<()>;
    /// `pq_vss::on_dealer_commit`.
    async fn vss_commit(&self, vss: &Addr, commitments: &[[u8; 32]], ct_digests: &[[u8; 32]], z_hash: &[u8; 32]) -> Result<()>;
    /// `on_share_holder_ack` (single, `position = None`) or `on_share_holder_ack_at` (dual).
    async fn vss_ack(&self, vss: &Addr, position: Option<u64>) -> Result<()>;
    /// `pq_vss::on_dealer_upload_z`.
    async fn vss_upload_z(&self, vss: &Addr, element_start: u64, elements: &[Vec<u64>]) -> Result<()>;
    /// `pq_vss::on_dealer_reveal`. `salt` must be empty unless `element_start == 0`.
    async fn vss_reveal(&self, vss: &Addr, position: u64, element_start: u64, salt: &[u8], elements: &[Vec<u64>]) -> Result<()>;
    /// `pq_dkr::on_new_holder_digest`.
    async fn dkr_post_digest(&self, dkr: &Addr, digest: &[u8; 32]) -> Result<()>;
}

// ── Aptos REST implementation ────────────────────────────────────────────────

pub struct AptosPqChain {
    rpc: AptosRpc,
    ace: String,
    me: Addr,
    me_hex: String,
    sk: ed25519_dalek::SigningKey,
    kinds: Mutex<HashMap<Addr, SessionKind>>,
    /// `pq_vss` session → its layout, fixed when the session is created: read once, not on every
    /// read of the session.
    layouts: Mutex<HashMap<Addr, VssLayout>>,
}

impl AptosPqChain {
    pub fn new(rpc: AptosRpc, ace: String, me_hex: &str, sk: ed25519_dalek::SigningKey) -> Result<Self> {
        let me = parse_addr(me_hex)?;
        Ok(AptosPqChain {
            rpc,
            ace,
            me,
            me_hex: addr_hex(&me),
            sk,
            kinds: Mutex::new(HashMap::new()),
            layouts: Mutex::new(HashMap::new()),
        })
    }

    fn f(&self, module_fn: &str) -> String {
        format!("{}::{}", self.ace, module_fn)
    }

    /// The layout of `pq_vss` session `addr` (`s`: the session as read).
    async fn vss_layout(&self, addr: &Addr, s: &PqVssSessionBcs) -> Result<VssLayout> {
        if !self.view_bool("pq_vss::is_dual", &[a(addr)]).await? {
            return Ok(VssLayout::Single { n: s.share_holders.len(), t: s.threshold as usize });
        }
        let r = self.view("pq_vss::dual_layout", &[a(addr)]).await?;
        let g = |i: usize| value_u64(r.get(i)).map(|v| v as usize).ok_or_else(|| anyhow!("dual_layout[{i}]"));
        Ok(VssLayout::Dual { n_old: g(0)?, t_old: g(1)?, n_new: g(2)?, t_new: g(3)? })
    }

    async fn submit(&self, module_fn: &str, args: &[TxnArg<'_>]) -> Result<()> {
        let vk = self.sk.verifying_key();
        self.rpc
            .submit_txn(&self.sk, &vk, &self.me_hex, &self.f(module_fn), &[], args)
            .await
            .map(|_| ())
    }

    async fn view(&self, module_fn: &str, args: &[Value]) -> Result<Vec<Value>> {
        self.rpc.call_view(&self.f(module_fn), args).await
    }

    async fn view_bytes(&self, module_fn: &str, args: &[Value]) -> Result<Vec<u8>> {
        let r = self.view(module_fn, args).await?;
        let h = r
            .first()
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("{module_fn}: expected a hex string"))?;
        hex::decode(h.trim_start_matches("0x")).map_err(|e| anyhow!("{module_fn}: {e}"))
    }

    async fn view_u64(&self, module_fn: &str, args: &[Value]) -> Result<u64> {
        let r = self.view(module_fn, args).await?;
        value_u64(r.first()).ok_or_else(|| anyhow!("{module_fn}: expected a u64"))
    }

    async fn view_bool(&self, module_fn: &str, args: &[Value]) -> Result<bool> {
        let r = self.view(module_fn, args).await?;
        r.first().and_then(|v| v.as_bool()).ok_or_else(|| anyhow!("{module_fn}: expected a bool"))
    }

    async fn has_resource(&self, addr: &Addr, ty: &str) -> bool {
        self.rpc.get_resource_data(&addr_hex(addr), &self.f(ty)).await.is_ok()
    }
}

fn value_u64(v: Option<&Value>) -> Option<u64> {
    match v? {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

/// A JSON `vector<u64>` (decimal strings) as limbs.
fn limbs(v: Option<&Value>, what: &str) -> Result<Vec<u64>> {
    v.and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("{what}: expected an array"))?
        .iter()
        .map(|x| value_u64(Some(x)).ok_or_else(|| anyhow!("{what}: bad limb")))
        .collect()
}

fn a(addr: &Addr) -> Value {
    json!(addr_hex(addr))
}

fn u(v: u64) -> Value {
    json!(v.to_string())
}

fn xwing_from_pke(ek: pke::EncryptionKey) -> Result<pke_xwing::EncryptionKey> {
    match ek {
        pke::EncryptionKey::XWing(k) => {
            k.validate()?;
            Ok(k)
        }
        _ => Err(anyhow!("pq_share_key holds a non-X-Wing key")),
    }
}

fn json_addrs(v: &Value, field: &str) -> Result<Vec<Addr>> {
    v[field]
        .as_array()
        .ok_or_else(|| anyhow!("missing {field}"))?
        .iter()
        .map(|x| parse_addr(x.as_str().unwrap_or("")))
        .collect()
}

#[async_trait::async_trait]
impl PqChain for AptosPqChain {
    fn me(&self) -> Addr {
        self.me
    }

    async fn now_micros(&self) -> Result<u64> {
        self.rpc.get_ledger_timestamp_micros().await
    }

    async fn auth_key(&self, account: &Addr) -> Result<[u8; 32]> {
        let info = self.rpc.get_account(&addr_hex(account)).await?;
        let raw = hex::decode(info.authentication_key.trim_start_matches("0x"))?;
        raw.as_slice().try_into().map_err(|_| anyhow!("authentication key is not 32 bytes"))
    }

    async fn endpoint(&self, worker: &Addr) -> Result<Option<String>> {
        match self.view("worker_config::get_endpoint", &[a(worker)]).await {
            Ok(r) => Ok(r.first().and_then(|v| v.as_str()).map(|s| s.to_string())),
            Err(_) => Ok(None),
        }
    }

    async fn share_keys(&self, worker: &Addr) -> Result<Vec<(Addr, pke_xwing::EncryptionKey)>> {
        let b = self.view_bytes("pq_share_key::get_all_keys_bcs", &[a(worker)]).await?;
        let keys: Vec<(Addr, pke::EncryptionKey)> =
            bcs::from_bytes(&b).map_err(|e| anyhow!("ShareKeys BCS: {e}"))?;
        keys.into_iter().map(|(e, k)| Ok((e, xwing_from_pke(k)?))).collect()
    }

    async fn share_key(&self, worker: &Addr, epoch_change: &Addr) -> Result<pke_xwing::EncryptionKey> {
        let b = self.view_bytes("pq_share_key::get_key_bcs", &[a(worker), a(epoch_change)]).await?;
        xwing_from_pke(bcs::from_bytes(&b).map_err(|e| anyhow!("EncryptionKey BCS: {e}"))?)
    }

    async fn register_share_key(&self, epoch_change: &Addr, ek: &pke_xwing::EncryptionKey) -> Result<()> {
        let bytes = bcs::to_bytes(&pke::EncryptionKey::XWing(ek.clone()))?;
        let ec = addr_hex(epoch_change);
        self.submit("pq_share_key::register", &[TxnArg::Address(&ec), TxnArg::Bytes(&bytes)]).await
    }

    async fn session_kind(&self, addr: &Addr) -> Result<SessionKind> {
        if let Some(k) = self.kinds.lock().unwrap().get(addr) {
            return Ok(*k);
        }
        let kind = if self.has_resource(addr, "pq_dkg::Session").await {
            SessionKind::PqDkg
        } else if self.has_resource(addr, "pq_dkr::Session").await {
            SessionKind::PqDkr
        } else {
            SessionKind::Other
        };
        // `Other` may be a session the fullnode has not indexed yet; only cache positives.
        if kind != SessionKind::Other {
            self.kinds.lock().unwrap().insert(*addr, kind);
        }
        Ok(kind)
    }

    async fn epoch_change_subsessions(&self, epoch_change: &Addr) -> Result<(Vec<Addr>, Vec<Addr>)> {
        let data = self
            .rpc
            .get_resource_data(&addr_hex(epoch_change), &self.f("epoch_change::Session"))
            .await?;
        Ok((json_addrs(&data, "dkrs")?, json_addrs(&data, "dkgs")?))
    }

    async fn attempt_erasable(&self, epoch_change: &Addr) -> Result<bool> {
        self.view_bool("network::pq_attempt_erasable", &[a(epoch_change)]).await
    }

    async fn epoch_change_needs_key(&self, epoch_change: &Addr) -> Result<bool> {
        self.view_bool("epoch_change::pq_needs_key", &[a(epoch_change), a(&self.me)]).await
    }

    async fn pq_dkg(&self, addr: &Addr) -> Result<PqDkgSession> {
        let b = self.view_bytes("pq_dkg::get_session_bcs", &[a(addr)]).await?;
        bcs::from_bytes(&b).map_err(|e| anyhow!("pq_dkg::Session BCS: {e}"))
    }

    async fn pq_dkr(&self, addr: &Addr) -> Result<PqDkrSession> {
        let b = self.view_bytes("pq_dkr::get_session_bcs", &[a(addr)]).await?;
        bcs::from_bytes(&b).map_err(|e| anyhow!("pq_dkr::Session BCS: {e}"))
    }

    async fn pq_vss(&self, addr: &Addr) -> Result<PqVssSession> {
        let b = self.view_bytes("pq_vss::get_session_bcs", &[a(addr)]).await?;
        let s: PqVssSessionBcs = bcs::from_bytes(&b).map_err(|e| anyhow!("pq_vss::Session BCS: {e}"))?;
        let cached = self.layouts.lock().unwrap().get(addr).copied();
        let layout = match cached {
            Some(l) => l,
            None => {
                let l = self.vss_layout(addr, &s).await?;
                self.layouts.lock().unwrap().insert(*addr, l);
                l
            }
        };
        Ok(PqVssSession { addr: *addr, layout, s })
    }

    async fn vss_num_z_uploaded(&self, vss: &Addr) -> Result<u64> {
        self.view_u64("pq_vss::num_z_uploaded", &[a(vss)]).await
    }

    async fn vss_z(&self, vss: &Addr) -> Result<Vec<Vec<u64>>> {
        let n = self.vss_num_z_uploaded(vss).await?;
        let mut z = Vec::with_capacity(n as usize);
        for l in 0..n {
            let r = self.view("pq_vss::get_z_element", &[a(vss), u(l)]).await?;
            z.push(limbs(r.first(), "get_z_element")?);
        }
        Ok(z)
    }

    async fn vss_reveal_progress(&self, vss: &Addr, position: u64) -> Result<u64> {
        // Elements are revealed in order: binary search for the first missing one.
        let (mut lo, mut hi) = (0u64, super::vss::OPENING_ELEMENTS as u64);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.view_bool("pq_vss::has_revealed_element", &[a(vss), u(position), u(mid)]).await? {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }

    async fn vss_revealed_opening(&self, vss: &Addr, position: u64) -> Result<Reveal> {
        let salt_b = self.view_bytes("pq_vss::get_revealed_salt", &[a(vss), u(position)]).await?;
        let salt: [u8; 32] = salt_b.as_slice().try_into().map_err(|_| anyhow!("salt is not 32 bytes"))?;
        let mut elements = Vec::with_capacity(super::vss::OPENING_ELEMENTS);
        for m in 0..super::vss::OPENING_ELEMENTS as u64 {
            let r = self.view("pq_vss::get_revealed_element", &[a(vss), u(position), u(m)]).await?;
            elements.push(limbs(r.first(), "get_revealed_element")?);
        }
        Ok(Reveal { salt, elements })
    }

    async fn touch_pq_dkg(&self, dkg: &Addr) -> Result<()> {
        self.submit("pq_dkg::touch_entry", &[TxnArg::Address(&addr_hex(dkg))]).await
    }

    async fn touch_pq_dkr(&self, dkr: &Addr) -> Result<()> {
        self.submit("pq_dkr::touch_entry", &[TxnArg::Address(&addr_hex(dkr))]).await
    }

    async fn vss_commit(&self, vss: &Addr, commitments: &[[u8; 32]], ct_digests: &[[u8; 32]], z_hash: &[u8; 32]) -> Result<()> {
        let c: Vec<Vec<u8>> = commitments.iter().map(|x| x.to_vec()).collect();
        let d: Vec<Vec<u8>> = ct_digests.iter().map(|x| x.to_vec()).collect();
        self.submit(
            "pq_vss::on_dealer_commit",
            &[TxnArg::Address(&addr_hex(vss)), TxnArg::VecBytes(&c), TxnArg::VecBytes(&d), TxnArg::Bytes(z_hash)],
        )
        .await
        .context("on_dealer_commit")
    }

    async fn vss_ack(&self, vss: &Addr, position: Option<u64>) -> Result<()> {
        let s = addr_hex(vss);
        match position {
            None => self.submit("pq_vss::on_share_holder_ack", &[TxnArg::Address(&s)]).await,
            Some(p) => self.submit("pq_vss::on_share_holder_ack_at", &[TxnArg::Address(&s), TxnArg::U64(p)]).await,
        }
    }

    async fn vss_upload_z(&self, vss: &Addr, element_start: u64, elements: &[Vec<u64>]) -> Result<()> {
        self.submit(
            "pq_vss::on_dealer_upload_z",
            &[TxnArg::Address(&addr_hex(vss)), TxnArg::U64(element_start), TxnArg::VecVecU64(elements)],
        )
        .await
    }

    async fn vss_reveal(&self, vss: &Addr, position: u64, element_start: u64, salt: &[u8], elements: &[Vec<u64>]) -> Result<()> {
        self.submit(
            "pq_vss::on_dealer_reveal",
            &[
                TxnArg::Address(&addr_hex(vss)),
                TxnArg::U64(position),
                TxnArg::U64(element_start),
                TxnArg::Bytes(salt),
                TxnArg::VecVecU64(elements),
            ],
        )
        .await
    }

    async fn dkr_post_digest(&self, dkr: &Addr, digest: &[u8; 32]) -> Result<()> {
        self.submit("pq_dkr::on_new_holder_digest", &[TxnArg::Address(&addr_hex(dkr)), TxnArg::Bytes(digest)])
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_vss_session_bcs_layout() {
        // Field order of `pq_vss::Session` (wire-formats §11.5).
        #[derive(serde::Serialize)]
        struct Mirror {
            dealer: Addr,
            share_holders: Vec<Addr>,
            threshold: u64,
            recipient_keys: Vec<Option<Addr>>,
            state_code: u8,
            deal_time_micros: u64,
            commitments: Vec<Vec<u8>>,
            ct_digests: Vec<Vec<u8>>,
            challenge_seed: Vec<u8>,
            z_hash: Vec<u8>,
            share_holder_acks: Vec<bool>,
            reveal_verified: Vec<bool>,
        }
        let m = Mirror {
            dealer: [1; 32],
            share_holders: vec![[2; 32], [3; 32]],
            threshold: 2,
            recipient_keys: vec![Some([5; 32]), None],
            state_code: 2,
            deal_time_micros: 77,
            commitments: vec![vec![9; 32]; 2],
            ct_digests: vec![vec![8; 32]; 2],
            challenge_seed: vec![7; 32],
            z_hash: vec![6; 32],
            share_holder_acks: vec![true, false],
            reveal_verified: vec![false, false],
        };
        let s: PqVssSessionBcs = bcs::from_bytes(&bcs::to_bytes(&m).unwrap()).unwrap();
        assert_eq!(s.recipient_keys, vec![Some([5; 32]), None]);
        assert_eq!(s.deal_time_micros, 77);
        assert_eq!(s.share_holder_acks, vec![true, false]);
    }

    #[test]
    fn pq_dkg_and_dkr_session_bcs_layout() {
        // Field order of `pq_dkg::Session` / `pq_dkr::Session`.
        #[derive(serde::Serialize)]
        struct Dkg {
            caller: Addr,
            workers: Vec<Addr>,
            threshold: u64,
            expected_usage: u64,
            note: String,
            state: u8,
            vss_sessions: Vec<Addr>,
            qualified: Vec<bool>,
            epoch_change: Addr,
            worker_keys: Vec<Option<Addr>>,
            vss_start_micros: u64,
        }
        let g = Dkg {
            caller: [1; 32],
            workers: vec![[2; 32]; 4],
            threshold: 2,
            expected_usage: 16,
            note: "n".into(),
            state: 1,
            vss_sessions: vec![[3; 32]],
            qualified: vec![],
            epoch_change: [9; 32],
            worker_keys: vec![Some([9; 32]), Some([9; 32]), Some([9; 32]), None],
            vss_start_micros: 1234,
        };
        let back: PqDkgSession = bcs::from_bytes(&bcs::to_bytes(&g).unwrap()).unwrap();
        assert_eq!(back.epoch_change, [9; 32]);
        assert_eq!(back.worker_keys, vec![Some([9; 32]), Some([9; 32]), Some([9; 32]), None]);
        assert_eq!(back.vss_start_micros, 1234);
        assert!(!back.dealing_phase_expired(1234 + DEALING_PHASE_MICROS - 1));
        assert!(back.dealing_phase_expired(1234 + DEALING_PHASE_MICROS));

        #[derive(serde::Serialize)]
        struct Dkr {
            caller: Addr,
            original_session: Addr,
            previous_session: Addr,
            expected_usage: u64,
            note: String,
            current_nodes: Vec<Addr>,
            current_threshold: u64,
            new_nodes: Vec<Addr>,
            new_threshold: u64,
            state_code: u8,
            vss_sessions: Vec<Addr>,
            q_rho: Vec<u64>,
            new_holder_digests: Vec<Vec<u8>>,
            agreed_digest: Vec<u8>,
            epoch_change: Addr,
            old_keys: Vec<Option<Addr>>,
            new_keys: Vec<Option<Addr>>,
            vss_start_micros: u64,
        }
        let d = Dkr {
            caller: [1; 32],
            original_session: [2; 32],
            previous_session: [3; 32],
            expected_usage: 16,
            note: String::new(),
            current_nodes: vec![[4; 32]; 4],
            current_threshold: 2,
            new_nodes: vec![[5; 32]; 4],
            new_threshold: 2,
            state_code: 4,
            vss_sessions: vec![],
            q_rho: vec![0, 3],
            new_holder_digests: vec![vec![]; 4],
            agreed_digest: vec![],
            epoch_change: [5; 32],
            old_keys: vec![Some([5; 32]), None, Some([5; 32]), Some([5; 32])],
            new_keys: vec![Some([5; 32]); 4],
            vss_start_micros: 77,
        };
        let back: PqDkrSession = bcs::from_bytes(&bcs::to_bytes(&d).unwrap()).unwrap();
        assert_eq!(back.epoch_change, [5; 32]);
        assert_eq!(back.old_keys, vec![Some([5; 32]), None, Some([5; 32]), Some([5; 32])]);
        assert_eq!(back.new_keys, vec![Some([5; 32]); 4]);
        assert_eq!(back.vss_start_micros, 77);
        // AWAIT_DIGESTS: the dealing phase is over, whatever the time.
        assert!(!back.dealing_phase_expired(u64::MAX));
    }

    #[test]
    fn share_keys_bcs_decodes_pke_enum() {
        let (ek, _) = super::super::keys::share_keypair(&[1u8; 32]);
        let keys = vec![([3u8; 32], pke::EncryptionKey::XWing(ek.clone()))];
        let b = bcs::to_bytes(&keys).unwrap();
        let back: Vec<(Addr, pke::EncryptionKey)> = bcs::from_bytes(&b).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(xwing_from_pke(back.into_iter().next().unwrap().1).unwrap(), ek);
        // 1219-byte encoding as pinned by pq_share_key::register's doc comment.
        assert_eq!(bcs::to_bytes(&pke::EncryptionKey::XWing(ek)).unwrap().len(), 1219);
    }
}
