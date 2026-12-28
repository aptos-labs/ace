// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! [`AptosPqChain`]: [`PqChain`] over the Aptos REST API, each call routed to its version
//! ([`super::versions`]).

use super::versions::{classify, SessionModule, Versions};
use super::{PqChain, PqDkgSession, PqDkrSession, PqReconSession, PqVssSession, PqVssSessionBcs, Registration, SessionKind};
use crate::pq::types::{addr_hex, parse_addr, Addr};
use crate::pq::vss::{Reveal, OPENING_ELEMENTS};
use crate::wlog;
use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vss_common::{pke, pke_xwing, AptosRpc, TxnArg};

pub struct AptosPqChain {
    rpc: AptosRpc,
    me: Addr,
    me_hex: String,
    sk: ed25519_dalek::SigningKey,
    versions: Versions,
    /// The deployment's core (`ace_core::core`, `ace_core::worker_config`).
    core: Addr,
    versions_read_at: std::sync::Mutex<Option<std::time::Instant>>,
    endpoints: std::sync::Mutex<std::collections::HashMap<Addr, (String, std::time::Instant)>>,
}

/// How often the current version is re-read from the core.
const VERSIONS_TTL: std::time::Duration = std::time::Duration::from_secs(10);
/// How long a worker's endpoint is cached.
const ENDPOINT_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

impl AptosPqChain {
    pub fn new(rpc: AptosRpc, me_hex: &str, sk: ed25519_dalek::SigningKey, core: Addr) -> Result<Self> {
        let me = parse_addr(me_hex)?;
        Ok(AptosPqChain {
            rpc,
            me,
            me_hex: addr_hex(&me),
            sk,
            versions: Versions::default(),
            core,
            versions_read_at: std::sync::Mutex::new(None),
            endpoints: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// This node's signing key (it signs the aggregate shares it serves).
    pub fn sk(&self) -> &ed25519_dalek::SigningKey {
        &self.sk
    }

    /// [`AptosPqChain::follow_core`], at most every ten seconds: protocol loops call it on every
    /// poll.
    pub async fn refresh_versions(&self) {
        {
            let mut at = self.versions_read_at.lock().unwrap();
            if at.is_some_and(|t| t.elapsed() < VERSIONS_TTL) {
                return;
            }
            *at = Some(std::time::Instant::now());
        }
        if let Err(e) = self.follow_core().await {
            wlog!("pq: read the current version from the core: {:#}", e);
        }
    }

    /// The peer endpoint `worker` registered (a long-term resource of its account), cached for a
    /// minute: where its protocols serve this node what it pulls.
    pub async fn peer_endpoint_of(&self, worker: &Addr) -> Result<String> {
        if let Some((e, at)) = self.endpoints.lock().unwrap().get(worker) {
            if at.elapsed() < ENDPOINT_CACHE_TTL {
                return Ok(e.clone());
            }
        }
        let e = self.peer_endpoint(worker).await.with_context(|| format!("peer endpoint of {}", addr_hex(worker)))?;
        self.endpoints.lock().unwrap().insert(*worker, (e.clone(), std::time::Instant::now()));
        Ok(e)
    }

    /// Make `user` and `peer` this node's registered endpoints: nothing if they are, else one
    /// transaction.
    pub async fn ensure_endpoints(&self, user: &str, peer: &str) -> Result<()> {
        let registered = (self.user_endpoint(&self.me).await, self.peer_endpoint(&self.me).await);
        if matches!(&registered, (Ok(u), Ok(p)) if u == user && p == peer) {
            return Ok(());
        }
        self.register_endpoints(user, peer).await.context("register the endpoints")?;
        wlog!("pq: registered endpoints (user {user}, peer {peer})");
        Ok(())
    }

    /// Read `core::current()` of the deployment this node is on, so that writes to a
    /// version that no longer runs the network are skipped. (The maintainer sets the versions
    /// itself every iteration, [`AptosPqChain::set_versions`].)
    pub async fn follow_core(&self) -> Result<()> {
        let r = self.rpc.call_view(&format!("{}::core::current", addr_hex(&self.core)), &[]).await?;
        let current = r.first().and_then(|v| v.as_str()).ok_or_else(|| anyhow!("core::current: expected an address"))?;
        self.versions.set_current(parse_addr(current)?);
        Ok(())
    }

    /// The versions read this maintainer iteration ([`Versions::set`]).
    pub fn set_versions(&self, current: Addr, read: Option<Addr>) {
        self.versions.set(current, read);
    }

    /// The version and module of the ACE session at `addr`; `None` if the fullnode shows none
    /// there (yet). Cached once found.
    async fn locate(&self, addr: &Addr) -> Result<Option<(Addr, SessionModule)>> {
        if let Some(found) = self.versions.session(addr) {
            return Ok(Some(found));
        }
        let types = self.rpc.get_resource_types(&addr_hex(addr)).await?;
        let found = classify(&types);
        if let Some((version, module)) = found {
            self.versions.remember(*addr, version, module);
        }
        Ok(found)
    }

    /// The version that created the session (or epoch change) at `addr`.
    async fn version_of(&self, addr: &Addr) -> Result<Addr> {
        let (version, _) = self.locate(addr).await?.ok_or_else(|| anyhow!("no ACE session at {}", addr_hex(addr)))?;
        Ok(version)
    }

    /// Submit `<version>::<module_fn>`. A write to a version that is not the current one is
    /// skipped and reported as done: nothing reads that version's sessions any more.
    async fn submit(&self, version: &Addr, module_fn: &str, args: &[TxnArg<'_>]) -> Result<()> {
        if !self.versions.writable(version) {
            self.note_skipped(version, module_fn);
            return Ok(());
        }
        let vk = self.sk.verifying_key();
        let function = format!("{}::{}", addr_hex(version), module_fn);
        self.rpc.submit_txn(&self.sk, &vk, &self.me_hex, &function, &[], args).await?;
        Ok(())
    }

    fn note_skipped(&self, version: &Addr, module_fn: &str) {
        if self.versions.note_skipped(version) {
            wlog!(
                "pq: version {} no longer runs the network: its transactions ({} and others) are skipped",
                addr_hex(version),
                module_fn
            );
        }
    }

    /// Submit `<version of session>::<module_fn>`.
    async fn submit_for(&self, session: &Addr, module_fn: &str, args: &[TxnArg<'_>]) -> Result<()> {
        let version = self.version_of(session).await?;
        self.submit(&version, module_fn, args).await
    }

    async fn view(&self, version: &Addr, module_fn: &str, args: &[Value]) -> Result<Vec<Value>> {
        self.rpc.call_view(&format!("{}::{}", addr_hex(version), module_fn), args).await
    }

    async fn view_bytes(&self, version: &Addr, module_fn: &str, args: &[Value]) -> Result<Vec<u8>> {
        let r = self.view(version, module_fn, args).await?;
        let h = r
            .first()
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("{module_fn}: expected a hex string"))?;
        hex::decode(h.trim_start_matches("0x")).map_err(|e| anyhow!("{module_fn}: {e}"))
    }

    async fn view_u64(&self, version: &Addr, module_fn: &str, args: &[Value]) -> Result<u64> {
        let r = self.view(version, module_fn, args).await?;
        value_u64(r.first()).ok_or_else(|| anyhow!("{module_fn}: expected a u64"))
    }

    async fn view_bool(&self, version: &Addr, module_fn: &str, args: &[Value]) -> Result<bool> {
        let r = self.view(version, module_fn, args).await?;
        r.first().and_then(|v| v.as_bool()).ok_or_else(|| anyhow!("{module_fn}: expected a bool"))
    }

    /// A view of the session at `session`, in the version that created it.
    async fn endpoint_view(&self, view: &str, worker: &Addr) -> Result<String> {
        let r = self.view(&self.core, view, &[a(worker)]).await?;
        r.first().and_then(|v| v.as_str()).map(str::to_string).ok_or_else(|| anyhow!("{view}: expected a string"))
    }

    async fn session_view(&self, session: &Addr, module_fn: &str, args: &[Value]) -> Result<Vec<Value>> {
        let version = self.version_of(session).await?;
        self.view(&version, module_fn, args).await
    }

    async fn session_bytes(&self, session: &Addr, module_fn: &str) -> Result<Vec<u8>> {
        let version = self.version_of(session).await?;
        self.view_bytes(&version, module_fn, &[a(session)]).await
    }
}

fn value_u64(v: Option<&Value>) -> Option<u64> {
    match v? {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

fn value_bool(v: Option<&Value>, what: &str) -> Result<bool> {
    v.and_then(|v| v.as_bool()).ok_or_else(|| anyhow!("{what}: expected a bool"))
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

pub(super) fn xwing_from_pke(ek: pke::EncryptionKey) -> Result<pke_xwing::EncryptionKey> {
    match ek {
        pke::EncryptionKey::XWing(k) => {
            k.validate()?;
            Ok(k)
        }
        _ => Err(anyhow!("the registered key is not an X-Wing key")),
    }
}

/// `pq_vss::HolderInfo` as `epoch_change::register` takes it.
#[derive(Deserialize, Serialize)]
struct RegDataWire {
    pk: pke::EncryptionKey,
}

/// `epoch_change::Registrations` (the bytes of `registrations_bcs`).
#[derive(Deserialize)]
struct RegistrationsWire {
    holders: Vec<Addr>,
    regs: Vec<Option<RegDataWire>>,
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

    async fn registrations(&self, epoch_change: &Addr) -> Result<Vec<(Addr, Option<Registration>)>> {
        let b = self.session_bytes(epoch_change, "epoch_change::registrations_bcs").await?;
        let w: RegistrationsWire = bcs::from_bytes(&b).map_err(|e| anyhow!("epoch_change::Registrations BCS: {e}"))?;
        ensure!(w.holders.len() == w.regs.len(), "registrations: {} holders, {} entries", w.holders.len(), w.regs.len());
        w.holders
            .into_iter()
            .zip(w.regs)
            .map(|(holder, reg)| {
                let reg = match reg {
                    None => None,
                    Some(r) => Some(Registration { pk: xwing_from_pke(r.pk)? }),
                };
                Ok((holder, reg))
            })
            .collect()
    }

    async fn must_register(&self, epoch_change: &Addr) -> Result<bool> {
        let r = self.session_view(epoch_change, "epoch_change::must_register", &[a(epoch_change), a(&self.me)]).await?;
        value_bool(r.first(), "must_register")
    }

    async fn register(&self, epoch_change: &Addr, reg: &Registration) -> Result<()> {
        let wire = RegDataWire { pk: pke::EncryptionKey::XWing(reg.pk.clone()) };
        let bytes = bcs::to_bytes(&wire)?;
        let ec = addr_hex(epoch_change);
        self.submit_for(epoch_change, "epoch_change::register", &[TxnArg::Address(&ec), TxnArg::Bytes(&bytes)])
            .await
    }

    async fn user_endpoint(&self, worker: &Addr) -> Result<String> {
        self.endpoint_view("worker_config::get_user_endpoint", worker).await
    }

    async fn peer_endpoint(&self, worker: &Addr) -> Result<String> {
        self.endpoint_view("worker_config::get_peer_endpoint", worker).await
    }

    async fn register_endpoints(&self, user: &str, peer: &str) -> Result<()> {
        let vk = self.sk.verifying_key();
        let function = format!("{}::worker_config::register_endpoints", addr_hex(&self.core));
        self.rpc.submit_txn(&self.sk, &vk, &self.me_hex, &function, &[], &[TxnArg::Str(user), TxnArg::Str(peer)]).await?;
        Ok(())
    }

    async fn session_kind(&self, addr: &Addr) -> Result<SessionKind> {
        Ok(self.locate(addr).await?.map_or(SessionKind::Other, |(_, m)| m.kind()))
    }

    async fn epoch_change_over(&self, epoch_change: &Addr) -> Result<bool> {
        for view in ["epoch_change::completed", "epoch_change::failed"] {
            let r = self.session_view(epoch_change, view, &[a(epoch_change)]).await?;
            if value_bool(r.first(), view)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn epoch_change_subsessions(&self, epoch_change: &Addr) -> Result<(Vec<Addr>, Vec<Addr>)> {
        let version = self.version_of(epoch_change).await?;
        let ty = format!("{}::epoch_change::Session", addr_hex(&version));
        let data = self.rpc.get_resource_data(&addr_hex(epoch_change), &ty).await?;
        Ok((json_addrs(&data, "dkrs")?, json_addrs(&data, "dkgs")?))
    }

    async fn pq_dkg(&self, addr: &Addr) -> Result<PqDkgSession> {
        let b = self.session_bytes(addr, "pq_dkg::get_session_bcs").await?;
        bcs::from_bytes(&b).map_err(|e| anyhow!("pq_dkg::Session BCS: {e}"))
    }

    async fn pq_dkr(&self, addr: &Addr) -> Result<PqDkrSession> {
        let b = self.session_bytes(addr, "pq_dkr::get_session_bcs").await?;
        bcs::from_bytes(&b).map_err(|e| anyhow!("pq_dkr::Session BCS: {e}"))
    }

    async fn pq_recon(&self, addr: &Addr) -> Result<PqReconSession> {
        let b = self.session_bytes(addr, "pq_recon::get_session_bcs").await?;
        bcs::from_bytes(&b).map_err(|e| anyhow!("pq_recon::Session BCS: {e}"))
    }

    async fn pq_vss(&self, addr: &Addr) -> Result<PqVssSession> {
        let b = self.session_bytes(addr, "pq_vss::get_session_bcs").await?;
        let s: PqVssSessionBcs = bcs::from_bytes(&b).map_err(|e| anyhow!("pq_vss::Session BCS: {e}"))?;
        PqVssSession::new(*addr, s)
    }

    async fn vss_num_z_uploaded(&self, vss: &Addr) -> Result<u64> {
        let version = self.version_of(vss).await?;
        self.view_u64(&version, "pq_vss::num_z_uploaded", &[a(vss)]).await
    }

    async fn vss_z(&self, vss: &Addr) -> Result<Vec<Vec<u64>>> {
        let version = self.version_of(vss).await?;
        let n = self.view_u64(&version, "pq_vss::num_z_uploaded", &[a(vss)]).await?;
        let mut z = Vec::with_capacity(n as usize);
        for l in 0..n {
            let r = self.view(&version, "pq_vss::get_z_element", &[a(vss), u(l)]).await?;
            z.push(limbs(r.first(), "get_z_element")?);
        }
        Ok(z)
    }

    async fn vss_reveal_progress(&self, vss: &Addr, position: u64) -> Result<u64> {
        let version = self.version_of(vss).await?;
        // Elements are revealed in order: binary search for the first missing one.
        let (mut lo, mut hi) = (0u64, OPENING_ELEMENTS as u64);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.view_bool(&version, "pq_vss::has_revealed_element", &[a(vss), u(position), u(mid)]).await? {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }

    async fn vss_revealed_opening(&self, vss: &Addr, position: u64) -> Result<Reveal> {
        let version = self.version_of(vss).await?;
        let salt_b = self.view_bytes(&version, "pq_vss::get_revealed_salt", &[a(vss), u(position)]).await?;
        let salt: [u8; 32] = salt_b.as_slice().try_into().map_err(|_| anyhow!("salt is not 32 bytes"))?;
        let mut elements = Vec::with_capacity(OPENING_ELEMENTS);
        for m in 0..OPENING_ELEMENTS as u64 {
            let r = self.view(&version, "pq_vss::get_revealed_element", &[a(vss), u(position), u(m)]).await?;
            elements.push(limbs(r.first(), "get_revealed_element")?);
        }
        Ok(Reveal { salt, elements })
    }

    async fn touch_pq_dkg(&self, dkg: &Addr) -> Result<()> {
        self.submit_for(dkg, "pq_dkg::touch_entry", &[TxnArg::Address(&addr_hex(dkg))]).await
    }

    async fn touch_pq_dkr(&self, dkr: &Addr) -> Result<()> {
        self.submit_for(dkr, "pq_dkr::touch_entry", &[TxnArg::Address(&addr_hex(dkr))]).await
    }

    async fn vss_commit(&self, vss: &Addr, commitments: &[[u8; 32]], ct_digests: &[[u8; 32]], z_hash: &[u8; 32]) -> Result<()> {
        let c: Vec<Vec<u8>> = commitments.iter().map(|x| x.to_vec()).collect();
        let d: Vec<Vec<u8>> = ct_digests.iter().map(|x| x.to_vec()).collect();
        let s = addr_hex(vss);
        let args = [TxnArg::Address(&s), TxnArg::VecBytes(&c), TxnArg::VecBytes(&d), TxnArg::Bytes(z_hash)];
        self.submit_for(vss, "pq_vss::on_dealer_commit", &args).await.context("on_dealer_commit")
    }

    async fn vss_ack(&self, vss: &Addr, position: Option<u64>) -> Result<()> {
        let s = addr_hex(vss);
        match position {
            None => self.submit_for(vss, "pq_vss::on_share_holder_ack", &[TxnArg::Address(&s)]).await,
            Some(p) => {
                self.submit_for(vss, "pq_vss::on_share_holder_ack_at", &[TxnArg::Address(&s), TxnArg::U64(p)]).await
            }
        }
    }

    async fn vss_upload_z(&self, vss: &Addr, element_start: u64, elements: &[Vec<u64>]) -> Result<()> {
        let s = addr_hex(vss);
        let args = [TxnArg::Address(&s), TxnArg::U64(element_start), TxnArg::VecVecU64(elements)];
        self.submit_for(vss, "pq_vss::on_dealer_upload_z", &args).await
    }

    async fn vss_reveal(&self, vss: &Addr, position: u64, element_start: u64, salt: &[u8], elements: &[Vec<u64>]) -> Result<()> {
        let s = addr_hex(vss);
        let args = [
            TxnArg::Address(&s),
            TxnArg::U64(position),
            TxnArg::U64(element_start),
            TxnArg::Bytes(salt),
            TxnArg::VecVecU64(elements),
        ];
        self.submit_for(vss, "pq_vss::on_dealer_reveal", &args).await
    }

    async fn dkg_ack(&self, dkg: &Addr) -> Result<()> {
        self.submit_for(dkg, "pq_dkg::on_worker_ack", &[TxnArg::Address(&addr_hex(dkg))]).await
    }

    async fn dkr_ack(&self, dkr: &Addr) -> Result<()> {
        self.submit_for(dkr, "pq_dkr::on_new_holder_ack", &[TxnArg::Address(&addr_hex(dkr))]).await
    }

    async fn recon_vote(&self, recon: &Addr, result_hash: &[u8; 32]) -> Result<()> {
        let r = addr_hex(recon);
        self.submit_for(recon, "pq_recon::vote", &[TxnArg::Address(&r), TxnArg::Bytes(result_hash)]).await
    }
}
