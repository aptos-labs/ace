// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The protocols (protocols.md §6). Each has a flat configuration, mirrored 1:1 by its
//! `network-node` command, and `run(cfg, shutdown_rx)`:
//!
//! | Protocol | Module | Command |
//! |---|---|---|
//! | VSS, one recipient | [`vss_recipient`] | `pq-vss-recipient` |
//! | VSS, the dealer | [`vss_dealer`] | `pq-vss-dealer` |
//! | DKG, one worker | [`dkg`] | `pq-dkg` |
//! | DKR, an old and/or new holder | [`dkr`] | `pq-dkr` |
//!
//! A protocol that contains others (a DKG contains the VSS dealer and recipients of its
//! sessions; a DKR likewise) starts each one by building that protocol's configuration and
//! calling its `run`. Protocols share the process's chain connection, state store and pull
//! server through [`super::runtime::Runtime`]: the first `run` of the process opens it from its
//! configuration's [`super::runtime::Connect`], the others find it open. [`epoch_change`] is the
//! maintainer's per-epoch-change client; it starts DKGs and DKRs the same way.
//!
//! **Recipients pull** (protocols.md §6.6; [`super::wire`]). A recipient asks the dealer for its
//! ciphertext once the dealer's commitment is on chain, and keeps asking with backoff until it
//! has it or the session leaves RECIPIENT_ACK. It stores what it fetched before it ACKs, so the
//! on-chain ACK means "I verified and durably stored my share". A new holder asks old holders for
//! masked openings only during the opening window. The serving side
//! ([`super::runtime::Runtime::serve`]) answers only signed requests from the holder of the
//! position asked about, rate-limited per requester. A dealer serves while its session is in
//! RECIPIENT_ACK or DEALER_REVEAL. Old holders serve openings only in AWAIT_DIGESTS and
//! strictly before the on-chain deadline.
//!
//! **Nothing authoritative lives in memory.** The in-memory state of an instance is caches
//! (regenerated dealings, pull backoff, the masked opening) or "already finished" markers; a
//! restarted node rebuilds everything from the chain and the state store and resumes. Dealings
//! are deterministic in the dealing seed (derandomized X-Wing encapsulation), so a restarted
//! dealer serves byte-identical ciphertexts, whose digests are on chain, without storing them.

pub mod common;
pub mod dkg;
pub mod dkr;
pub mod epoch_change;
pub mod vss_dealer;
pub mod vss_recipient;
