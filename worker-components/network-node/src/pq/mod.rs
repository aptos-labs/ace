// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Node-side plumbing for post-quantum (Pilvi dPRF) secrets: per-epoch keys,
//! PQ DKG and mask-and-open DKR (`docs/auditor/protocols.md` §6).
//!
//! Layers:
//!
//! * [`keys`] — one X-Wing key per worker per epoch (protocols.md §6.5): a fresh seed
//!   sampled when an epoch-change attempt enters AWAIT_KEYS, persisted in the
//!   state store, key `KDF(seed, "xwing-epoch-dk")` registered, with the node's
//!   endpoint, on the attempt's `epoch_change` session (`epoch_change::register`).
//!   It receives the attempt's shares and masked openings and, once the attempt
//!   reaches DONE, is the epoch's request-envelope key. Per-session dealing seeds
//!   `KDF(seed, session_addr)`.
//! * [`chain`] — the [`PqChain`] trait: views and entry functions of
//!   `epoch_change` (registrations), `pq_vss`, `pq_dkg`, `pq_dkr`, plus
//!   [`AptosPqChain`], the implementation over the Aptos REST API, which routes
//!   each call to the version of the ACE packages that created the session it
//!   is about.
//! * [`vss`] — [`PilviVss`]: Π_LA dealing / verification / reveal encoding over `pilvi::vss`.
//! * [`wire`] — point-to-point messages, **pulled by the recipient**: signed
//!   pull requests, dealing ciphertexts (authenticated by the on-chain
//!   `ct_digest`) and DKR masked openings (signed by the sender's account key,
//!   X-Wing encrypted to the recipient).
//! * [`pull`] — the pull client (HTTP) and its backoff.
//! * [`http_server`] — the pull server: the one HTTP route (`POST /pq/v1/fetch`) and the handlers
//!   protocols register with it. Nodes accept no unsolicited large uploads.
//!
//! The process-level resources each have their own module and are opened by the first protocol
//! that uses them, which later ones get back: the chain connection ([`chain::init_or_get`]), the
//! state store (`crate::state_store::init_or_get`) and the pull server
//! ([`http_server::init_or_get`]). A protocol knows only those it uses.
//! * [`shares`] — what a node keeps of the sessions it takes part in, and where.
//! * [`protocols`] — the protocols, each a flat `run(cfg, shutdown_rx)` that is also a
//!   `network-node` command: VSS recipient, VSS dealer, DKG, DKR, and the maintainer's
//!   epoch-change client, which starts the others.
//! * `epoch_cli` — one async client per committee membership, including
//!   both sides of an epoch change for a returning worker.
//! * [`retention`] — which epoch changes' material a node keeps, decided
//!   locally from one network snapshot, and the guard against stale
//!   snapshots (ledger versions).
//! * [`maintainer`] — [`PqMaintainer`]: wires the node into the maintainer
//!   loop (epoch clients from the network snapshot, erasure of the epoch
//!   changes no longer needed, epoch decryption keys for the `/secrets`
//!   snapshot).

pub mod chain;
mod epoch_cli;
pub mod http_server;
pub mod keys;
pub mod maintainer;
pub mod protocols;
pub mod pull;
pub mod retention;
pub mod shares;
pub mod types;
pub mod vss;
pub mod wire;

pub use chain::{AptosPqChain, PqChain};
pub use maintainer::{NetworkObservation, PqMaintainer, RunningEpochChange};
pub use protocols::{dkg, dkr_dst, dkr_src, recon, vss_dealer, vss_recipient};
pub use http_server::{pq_router, PqServe, PqServeTarget};
pub use protocols::common::Connect;
pub use types::{Addr, VssLayout};
pub use vss::PilviVss;
