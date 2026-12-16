// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Node-side plumbing for post-quantum (Pilvi dPRF) secrets: per-epoch keys,
//! PQ DKG and mask-and-open DKR (`docs/auditor/protocols.md` §6).
//!
//! Layers:
//!
//! * [`keys`] — one X-Wing key per worker per epoch (protocols.md §6.5): a fresh seed
//!   sampled when an epoch-change attempt enters AWAIT_KEYS, persisted in the
//!   state store, key `KDF(seed, "xwing-epoch-dk")` registered with
//!   `ace::pq_share_key` for the attempt's epoch change (the address of its
//!   `epoch_change` session). It receives the attempt's shares and masked
//!   openings and, once the attempt reaches DONE, is the epoch's
//!   request-envelope key. Per-session dealing seeds `KDF(seed, session_addr)`.
//! * [`chain`] — the [`PqChain`] trait: views and entry functions of
//!   `pq_share_key`, `pq_vss`, `pq_dkg`, `pq_dkr`, plus [`AptosPqChain`], the
//!   implementation over the Aptos REST API, which routes each call to the
//!   version of the ACE packages that created the session it is about.
//! * [`vss`] — the [`VssBackend`] trait (Π_LA dealing / verification / reveal
//!   encoding) and [`PilviVss`], its implementation over `pilvi::vss`.
//! * [`wire`] — point-to-point messages, **pulled by the recipient**: signed
//!   pull requests, dealing ciphertexts (authenticated by the on-chain
//!   `ct_digest`) and DKR masked openings (signed by the sender's account key,
//!   X-Wing encrypted to the recipient).
//! * [`transport`] — the pull client ([`PqTransport`], HTTP implementation),
//!   pull backoff, the per-requester rate limiter and the one HTTP route
//!   (`POST /pq/v1/fetch`). Nodes accept no unsolicited large uploads.
//! * [`node`] — [`PqNode`]: the maintainer-side state machine. Each
//!   [`PqNode::tick`] starts the work of every role this node has (DKG dealer /
//!   recipient, DKR dual dealer, recipient in both committees, decoder, digest
//!   poster) as tasks that run concurrently, one per session and role, each
//!   reading the chain and the state store and pulling what it is missing;
//!   [`PqNode::serve`] answers peers' pulls (dealings it dealt, its masked
//!   opening). Nothing authoritative lives in memory, so a restart resumes
//!   from the store.
//! * [`limits`] — [`ChainLimits`]: caps on one node's chain reads and
//!   transactions in flight.
//! * [`retention`] — which epoch changes' material a node keeps, decided
//!   locally from one network snapshot, and the guard against stale
//!   snapshots (ledger versions).
//! * [`maintainer`] — [`PqMaintainer`]: wires the node into the maintainer
//!   loop (view from the network snapshot, tick loop, erasure of the epoch
//!   changes no longer needed, epoch decryption keys for the `/secrets`
//!   snapshot).

pub mod chain;
pub mod keys;
pub mod limits;
pub mod maintainer;
pub mod node;
pub mod retention;
pub mod transport;
pub mod types;
pub mod vss;
pub mod wire;

#[cfg(test)]
mod fake_chain;
#[cfg(test)]
mod tests;

pub use chain::{AptosPqChain, PqChain};
pub use limits::ChainLimits;
pub use maintainer::{NetworkObservation, PqMaintainer, RunningEpochChange};
pub use node::{PqConfig, PqNode, PqView, TouchPolicy};
pub use transport::{pq_router, HttpTransport, PqServe, PqServeTarget, PqTransport};
pub use types::{Addr, VssLayout};
pub use vss::{PilviVss, VssBackend};
