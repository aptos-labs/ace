// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The protocols (protocols.md §6). Each has a flat configuration, mirrored 1:1 by its
//! `network-node` command, and `run(cfg, shutdown_rx)`:
//!
//! | Protocol | Module | Command |
//! |---|---|---|
//! | VSS, a holder of the session | [`vss_recipient`] | `pq-vss-recipient` |
//! | VSS, the dealer | [`vss_dealer`] | `pq-vss-dealer` |
//! | DKG, one worker | [`dkg`] | `pq-dkg` |
//! | DKR, one old holder | [`dkr_src`] | `pq-dkr-src` |
//! | DKR, one new holder | [`dkr_dst`] | `pq-dkr-dst` |
//! | reconstruction, one holder | [`recon`] | `pq-recon` |
//! | epoch change, one committee's side | [`epoch_change`] | `pq-epoch-change` |
//!
//! A protocol that contains others (a DKG contains the VSS dealer and holders of its sessions; a
//! DKR old holder contains those and a reconstruction) starts each one by building that
//! protocol's configuration and calling its `run`. The process's chain connection, state store
//! and pull server are each opened by the first protocol that uses them, and later ones get the
//! same ([`super::chain::init_or_get`], `crate::state_store::init_or_get`,
//! [`super::http_server::init_or_get`]); a protocol knows only those it uses. [`epoch_change`] starts the DKGs and DKR old and new holders of an attempt the same way.
//!
//! **Holders pull** (protocols.md §6.6; [`super::wire`]). A VSS holder asks the dealer for its
//! ciphertext once the dealer's commitment is on chain, and keeps asking with backoff until it
//! has it or the session is over. It stores what it fetched before it ACKs, so the on-chain ACK
//! means "I verified and durably stored my share". Reconstruction holders pull each other's
//! aggregate shares, and the new holders of a DKR pull the public result. The serving side
//! ([`super::http_server`]) answers anyone: what a response holds is encrypted to its holder,
//! signed by its sender and checked by the asker, or public.
//!
//! **Nothing authoritative lives in memory.** The in-memory state of an instance is caches
//! (regenerated dealings, pull backoff, the aggregate share) or "already finished" markers; a
//! restarted node rebuilds everything from the chain and the state store and resumes. Dealings
//! are deterministic in the dealing seed (derandomized X-Wing encapsulation), so a restarted
//! dealer serves byte-identical ciphertexts, whose digests are on chain, without storing them.

pub mod common;
pub mod dkg;
pub mod dkr_dst;
pub mod dkr_src;
pub mod epoch_change;
pub mod recon;
pub mod vss_dealer;
pub mod vss_recipient;
