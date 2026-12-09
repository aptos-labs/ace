// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Node-side plumbing for post-quantum (Pilvi dPRF) secrets: per-epoch keys,
//! PQ DKG and mask-and-open DKR (proposal §5–§8, `docs/auditor/protocols.md` §9).
//!
//! Layers:
//!
//! * [`keys`] — per-epoch seed (§8.2): sampled at epoch start, persisted in
//!   the state store, X-Wing share key `KDF(seed, "xwing-share-dk")`
//!   registered with `ace::pq_share_key`, per-session dealing seeds
//!   `KDF(seed, session_addr)`.
//! * [`chain`] — the [`PqChain`] trait: views and entry functions of
//!   `pq_share_key`, `pq_vss`, `pq_dkg`, `pq_dkr`, plus [`AptosPqChain`], the
//!   implementation over the Aptos REST API (same submission path as v5).
//! * [`vss`] — the [`VssBackend`] trait: Π_LA dealing / verification / reveal
//!   encoding. The real implementation (`pilvi::vss`) is not merged yet; a
//!   fake backend exists for tests only.
//! * [`wire`] — point-to-point messages: dealing ciphertexts (authenticated
//!   by the on-chain `ct_digest`) and DKR masked openings (signed by the
//!   sender's account key, X-Wing encrypted to the recipient).
//! * [`transport`] — outbound delivery ([`PqTransport`], HTTP implementation)
//!   and the inbound HTTP routes. Inbound messages are verified and **stored
//!   before they are acknowledged**; a 200 means "durably stored".
//! * [`node`] — [`PqNode`]: the maintainer-side state machine. Each
//!   [`PqNode::tick`] reads the chain and the state store and performs every
//!   role this node has (DKG dealer / recipient, DKR dual dealer, recipient in
//!   both committees, masked opening sender, decoder, digest poster). Nothing
//!   authoritative lives in memory, so a restart resumes from the store.

pub mod chain;
pub mod keys;
pub mod node;
pub mod transport;
pub mod types;
pub mod vss;
pub mod wire;

#[cfg(test)]
mod fake_chain;
#[cfg(test)]
mod tests;

pub use chain::{AptosPqChain, PqChain};
pub use node::{PqConfig, PqNode, PqView, TouchPolicy};
pub use transport::{pq_router, HttpTransport, PqInbound, PqInboundTarget, PqTransport};
pub use types::{Addr, VssLayout};
pub use vss::VssBackend;
