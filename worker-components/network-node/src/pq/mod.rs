// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Node-side plumbing for post-quantum (Pilvi dPRF) secrets: per-epoch keys,
//! PQ DKG and mask-and-open DKR (proposal §5–§8, `docs/auditor/protocols.md` §9).
//!
//! Layers:
//!
//! * [`keys`] — one X-Wing key per worker per epoch (§8.2): a fresh seed
//!   sampled when a transition attempt enters AWAIT_KEYS, persisted in the
//!   state store, key `KDF(seed, "xwing-epoch-dk")` registered with
//!   `ace::pq_share_key` under the attempt's label (a monotonic counter kept
//!   by `ace::network`, not the epoch number). It receives the attempt's
//!   shares and masked openings and, once the attempt reaches DONE, is the
//!   epoch's request-envelope key. Per-session dealing seeds
//!   `KDF(seed, session_addr)`.
//! * [`chain`] — the [`PqChain`] trait: views and entry functions of
//!   `pq_share_key`, `pq_vss`, `pq_dkg`, `pq_dkr`, plus [`AptosPqChain`], the
//!   implementation over the Aptos REST API (same submission path as v5).
//! * [`vss`] — the [`VssBackend`] trait (Π_LA dealing / verification / reveal
//!   encoding) and [`PilviVss`], its implementation over `pilvi::vss`.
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
//! * [`maintainer`] — [`PqMaintainer`]: wires the node into the maintainer
//!   loop (view from the network state, tick loop, state-store GC by key
//!   label, epoch decryption keys for the `/secrets` snapshot).

pub mod chain;
pub mod keys;
pub mod maintainer;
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
pub use maintainer::{NetworkObservation, PqMaintainer};
pub use node::{PqConfig, PqNode, PqView, TouchPolicy};
pub use transport::{pq_router, HttpTransport, PqInbound, PqInboundTarget, PqTransport};
pub use types::{Addr, VssLayout};
pub use vss::{PilviVss, VssBackend};
