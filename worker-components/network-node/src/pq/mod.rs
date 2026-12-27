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
//! * [`transport`] — the pull client (HTTP), pull backoff, the per-requester rate limiter
//!   and the one HTTP route (`POST /pq/v1/fetch`). Nodes accept no unsolicited large uploads.
//! * [`runtime`] — the process-level resources every protocol shares: chain connection,
//!   state store, account key, pull client, pull server and the handlers registered with it,
//!   and erasure of an epoch change's material. Opened by the first protocol that runs.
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
pub mod keys;
pub mod maintainer;
pub mod protocols;
pub mod retention;
pub mod runtime;
pub mod shares;
pub mod transport;
pub mod types;
pub mod vss;
pub mod wire;

pub use chain::{AptosPqChain, PqChain};
pub use maintainer::{NetworkObservation, PqMaintainer, RunningEpochChange};
pub use protocols::{dkg, dkr_dst, dkr_src, recon, vss_dealer, vss_recipient};
pub use runtime::{Connect, Runtime};
pub use transport::{pq_router, HttpTransport, PqServe, PqServeTarget};
pub use types::{Addr, VssLayout};
pub use vss::PilviVss;
