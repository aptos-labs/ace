// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Chain bindings for the PQ flows: `epoch_change` registrations and attempt views, `pq_vss`,
//! `pq_dkg` and `pq_dkr` (formats in wire-formats §5). The network-level state
//! (`network::state_view_bcs`) is read by the maintainer loop, once per iteration, not through
//! this trait.
//!
//! [`PqChain`] is bound to one signer (this node's account). [`AptosPqChain`] implements it over
//! the Aptos REST API (`vss_common::AptosRpc::submit_txn`, orderless transactions, optional gas
//! station), routing every call to the version of the ACE packages it belongs to
//! ([`versions`]).

mod aptos;
mod sessions;
#[cfg(test)]
mod tests;
pub mod versions;

pub use aptos::AptosPqChain;
pub use sessions::{HolderInfo, PqDkgSession, PqDkrSession, PqReconSession, PqVssSession, PqVssSessionBcs};

use super::types::Addr;
use super::vss::Reveal;
use anyhow::Result;
use vss_common::pke_xwing;

/// What the chain connection of a process is made from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainConfig {
    pub rpc_url: String,
    pub rpc_api_key: Option<String>,
    pub rpc_gas_key: Option<String>,
    /// The deployment's core address (`ace_core::core`): the version it names runs the network;
    /// each session call goes to the version that created the session.
    pub ace_core: String,
    pub worker_addr: String,
    /// Ed25519 private key hex (0x prefix optional).
    pub worker_sk_hex: String,
}

static CHAIN: std::sync::Mutex<Option<(ChainConfig, std::sync::Arc<AptosPqChain>)>> = std::sync::Mutex::new(None);

/// The process's chain connection; opened from `cfg` by the first call. A later call with a
/// different configuration is an error.
pub fn init_or_get(cfg: &ChainConfig) -> Result<std::sync::Arc<AptosPqChain>> {
    use vss_common::{normalize_account_addr, parse_ed25519_signing_key_hex, AptosRpc};
    let mut slot = CHAIN.lock().unwrap();
    if let Some((open, chain)) = slot.as_ref() {
        anyhow::ensure!(open == cfg, "this process is already connected as {:?}, not {:?}", open.worker_addr, cfg.worker_addr);
        return Ok(chain.clone());
    }
    let rpc = AptosRpc::new_with_gas_key(cfg.rpc_url.clone(), cfg.rpc_api_key.clone(), cfg.rpc_gas_key.clone());
    let sk = parse_ed25519_signing_key_hex(&cfg.worker_sk_hex)?;
    let core = super::types::parse_addr(&normalize_account_addr(&cfg.ace_core))?;
    let chain = std::sync::Arc::new(AptosPqChain::new(rpc, &normalize_account_addr(&cfg.worker_addr), sk, core)?);
    *slot = Some((cfg.clone(), chain.clone()));
    Ok(chain)
}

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
pub const DKG_STATE_AWAIT_WORKER_ACKS: u8 = 4;

pub const DKR_STATE_DUAL_GEN_MASK: u8 = 1;
pub const DKR_STATE_DONE: u8 = 2;
pub const DKR_STATE_FAIL: u8 = 3;
pub const DKR_STATE_PUBLISH_MASKED_SECRET: u8 = 4;
pub const DKR_STATE_AWAIT_NEW_HOLDER_ACKS: u8 = 5;

pub const RECON_STATE_ACTIVE: u8 = 0;
pub const RECON_STATE_DONE: u8 = 1;
pub const RECON_STATE_FAIL: u8 = 2;

/// `pq_vss::ACK_WINDOW_MICROS` (5 minutes; the reasoning is in `pq_vss`).
pub const ACK_WINDOW_MICROS: u64 = 300_000_000;
/// `pq_vss::DEALING_PHASE_MICROS` (20 minutes): `pq_dkg` / `pq_dkr` close their dealing phase
/// at the latest this long after `vss_start_micros`.
pub const DEALING_PHASE_MICROS: u64 = 1_200_000_000;
/// `pq_vss::MAX_ELEMENTS_PER_TX`.
pub const MAX_ELEMENTS_PER_TX: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    PqDkg,
    PqDkr,
    PqVss,
    /// Not a `pq_dkg` / `pq_dkr` / `pq_vss` session (or not visible yet).
    Other,
}

/// What a holder registers with an epoch-change attempt (BCS `pq_vss::HolderInfo`,
/// wire-formats §5.7): its X-Wing key for the epoch the attempt sets up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub pk: pke_xwing::EncryptionKey,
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

    /// `epoch_change::registrations_bcs(epoch_change)`: every holder of the attempt, with what it
    /// registered if it did. Final once the attempt left AWAIT_KEYS.
    async fn registrations(&self, epoch_change: &Addr) -> Result<Vec<(Addr, Option<Registration>)>>;
    /// `epoch_change::must_register(epoch_change, me)`: this node is a holder of the attempt (it
    /// is in `nxt_nodes`, or in `cur_nodes` and a secret is reshared).
    async fn must_register(&self, epoch_change: &Addr) -> Result<bool>;
    /// `epoch_change::register(epoch_change, bcs(HolderInfo))`.
    async fn register(&self, epoch_change: &Addr, reg: &Registration) -> Result<()>;
    /// The user endpoint `worker` registered in `ace_core::worker_config` (a long-term resource of
    /// its account): where clients send their requests.
    async fn user_endpoint(&self, worker: &Addr) -> Result<String>;
    /// Its peer endpoint: where the other nodes pull what its protocols serve.
    async fn peer_endpoint(&self, worker: &Addr) -> Result<String>;
    /// `ace_core::worker_config::register_endpoints`: this node's endpoints, replacing the old ones.
    async fn register_endpoints(&self, user: &str, peer: &str) -> Result<()>;

    /// Whether `addr` is a `pq_dkg` / `pq_dkr` session.
    async fn session_kind(&self, addr: &Addr) -> Result<SessionKind>;
    /// The attempt is over: `epoch_change::completed` or `epoch_change::failed`.
    async fn epoch_change_over(&self, epoch_change: &Addr) -> Result<bool>;
    /// `epoch_change::Session` → `(dkrs, dkgs)`.
    async fn epoch_change_subsessions(&self, epoch_change: &Addr) -> Result<(Vec<Addr>, Vec<Addr>)>;
    async fn pq_dkg(&self, addr: &Addr) -> Result<PqDkgSession>;
    async fn pq_dkr(&self, addr: &Addr) -> Result<PqDkrSession>;
    async fn pq_recon(&self, addr: &Addr) -> Result<PqReconSession>;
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
    /// `pq_dkg::on_worker_ack`.
    async fn dkg_ack(&self, dkg: &Addr) -> Result<()>;
    /// `pq_dkr::on_new_holder_ack`.
    async fn dkr_ack(&self, dkr: &Addr) -> Result<()>;
    /// `pq_recon::vote`.
    async fn recon_vote(&self, recon: &Addr, result_hash: &[u8; 32]) -> Result<()>;
}
