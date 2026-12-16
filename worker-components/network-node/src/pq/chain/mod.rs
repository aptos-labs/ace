// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Chain bindings for the PQ flows: `pq_share_key`, `pq_vss`, `pq_dkg`, `pq_dkr` and the
//! `epoch_change` attempt views (formats in wire-formats §5). The network-level state
//! (`network::state_view_bcs`) is read by the maintainer loop, once per iteration, not through
//! this trait.
//!
//! [`PqChain`] is bound to one signer (this node's account). [`AptosPqChain`] implements it over
//! the Aptos REST API (`vss_common::AptosRpc::submit_txn`, orderless transactions, optional gas
//! station), routing every call to the version of the ACE packages it belongs to
//! ([`versions`]). The in-process tests implement it with a simulator.

mod aptos;
mod sessions;
#[cfg(test)]
mod tests;
pub mod versions;

pub use aptos::AptosPqChain;
pub use sessions::{PqDkgSession, PqDkrSession, PqVssSession, PqVssSessionBcs};

use super::types::Addr;
use super::vss::Reveal;
use anyhow::Result;
use vss_common::pke_xwing;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    PqDkg,
    PqDkr,
    /// Not a `pq_dkg` / `pq_dkr` session (or not visible yet).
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

    /// The key `worker` registered for `epoch_change` (`pq_share_key::get_key_bcs`), if any.
    async fn find_share_key(&self, worker: &Addr, epoch_change: &Addr) -> Result<Option<pke_xwing::EncryptionKey>>;
    /// `pq_share_key::get_key_bcs(worker, epoch_change)`; an error if there is none.
    async fn share_key(&self, worker: &Addr, epoch_change: &Addr) -> Result<pke_xwing::EncryptionKey>;
    /// `pq_share_key::register(epoch_change, ek)`.
    async fn register_share_key(&self, epoch_change: &Addr, ek: &pke_xwing::EncryptionKey) -> Result<()>;

    /// Whether `addr` is a `pq_dkg` / `pq_dkr` session.
    async fn session_kind(&self, addr: &Addr) -> Result<SessionKind>;
    /// `epoch_change::Session` → `(dkrs, dkgs)`.
    async fn epoch_change_subsessions(&self, epoch_change: &Addr) -> Result<(Vec<Addr>, Vec<Addr>)>;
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
