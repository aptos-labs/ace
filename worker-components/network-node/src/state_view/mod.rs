// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The maintainer loop's network-state read, once per iteration ([`StateViewReader`]).
//!
//! The node holds only the core address C (`--ace-deployment-addr`). Each iteration it reads
//! `C::core::current()`, the version X that runs the network, and then
//! `X::network::state_view_bcs` (wire-formats.md §4.5), with the ledger version it was read at.
//! Every network-level decision of the iteration (activation, `network::touch`, the PQ node) is
//! made from that read ([`Reading`]).
//!
//! Between a handover (or the core's `initialize`) and the activation of the new version X
//! (`X::network::activate`, which any node may submit), X has no state and its view aborts. The
//! node then reads the handoff X will start from (`core::handoff()`): the epoch, committee,
//! epoch keys and secrets as the predecessor left them, which X imports unchanged at activation.
//! So the PQ node keeps serving and retaining exactly what it did at the end of the predecessor.

mod handoff;
mod reader;
#[cfg(test)]
mod tests;
mod view;

pub(crate) use reader::{Reading, StateViewReader};
pub(crate) use view::Snapshot;
