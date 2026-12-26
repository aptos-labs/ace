// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One maintainer iteration ([`NetworkLoop::iterate`]):
//!
//! 1. read the network state through the core ([`crate::state_view`]): the current version X
//!    and its state, or its handoff while X is not activated;
//! 2. hand it to the PQ node, with the versions its chain calls are routed by;
//! 3. if X is not activated and this node is in the committee, submit `X::network::activate`
//!    (once per iteration until a reading shows X active; every member does, so the switch does
//!    not wait for any one of them, and the losers' `E_ALREADY_ACTIVE` aborts are ignored);
//! 4. otherwise, in this node's rotating slot (one committee member per [`ITERATION_INTERVAL`]),
//!    submit `X::network::touch` when it has something to do (an epoch change runs, the epoch is
//!    over, or a proposal passed).
//!
//! Chain errors are logged and never stop the loop; the next iteration reads again.

use super::{NodeIdentity, ITERATION_INTERVAL};
use crate::pq::chain::versions::is_already_active_abort;
use crate::pq::types::{addr_hex, parse_addr, Addr};
use crate::pq::PqMaintainer;
use crate::secrets::LocalSecrets;
use crate::state_view::{Reading, Snapshot, StateViewReader};
use crate::wlog;
use anyhow::Result;
use std::sync::Arc;
use vss_common::should_submit_rotating_touch;

pub(super) struct NetworkLoop {
    node: NodeIdentity,
    me: Addr,
    sk: ed25519_dalek::SigningKey,
    reader: StateViewReader,
    pq: Option<Arc<PqMaintainer>>,
    local: LocalSecrets,
    /// The (version, activated) last logged.
    shown: Option<(Addr, bool)>,
}

fn now_micros() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_micros() as u64
}

impl NetworkLoop {
    pub fn new(
        node: NodeIdentity,
        sk: ed25519_dalek::SigningKey,
        pq: Option<Arc<PqMaintainer>>,
        local: LocalSecrets,
    ) -> Result<Self> {
        let me = parse_addr(&node.account_addr)?;
        let reader = StateViewReader::new(&node.core);
        Ok(NetworkLoop { node, me, sk, reader, pq, local, shown: None })
    }

    pub async fn iterate(&mut self) {
        let reading = match self.reader.fetch(&self.node.rpc).await {
            Ok(r) => r,
            Err(e) => {
                wlog!("network-node: fetch state view error: {:#}", e);
                return;
            }
        };
        self.log_version(&reading);
        let snapshot = &reading.snapshot;
        if let Some(pq) = &self.pq {
            pq.set_versions(snapshot.version(), reading.read_version);
            pq.on_state(&snapshot.pq_observation(), &self.local).await;
        }
        if !reading.active {
            if snapshot.cur_nodes().contains(&self.me) {
                self.submit(snapshot.version(), "network::activate").await;
            }
        } else if self.in_my_slot(snapshot) && snapshot.successor().is_none() && snapshot.touch_due(now_micros()) {
            self.submit(snapshot.version(), "network::touch").await;
        }
    }

    /// Whether this iteration is this node's slot among the snapshot's committee.
    fn in_my_slot(&self, snapshot: &Snapshot) -> bool {
        let nodes = snapshot.cur_nodes();
        nodes
            .iter()
            .position(|n| *n == self.me)
            .is_some_and(|idx| should_submit_rotating_touch(idx, nodes.len(), ITERATION_INTERVAL.as_secs()))
    }

    /// Submit `<version>::<module_fn>()`. Losing an activation race is not an error.
    async fn submit(&self, version: Addr, module_fn: &str) {
        let function = format!("{}::{}", addr_hex(&version), module_fn);
        let vk = self.sk.verifying_key();
        let sent = self.node.rpc.submit_txn(&self.sk, &vk, &self.node.account_addr, &function, &[], &[]).await;
        match sent {
            Ok(_) if module_fn == "network::activate" => wlog!("network-node: activated version {}", addr_hex(&version)),
            Ok(_) => {}
            Err(e) if is_already_active_abort(&format!("{e:#}")) => {}
            Err(e) => wlog!("network-node: {} error: {:#}", module_fn, e),
        }
    }

    fn log_version(&mut self, reading: &Reading) {
        let now = (reading.snapshot.version(), reading.active);
        if self.shown == Some(now) {
            return;
        }
        self.shown = Some(now);
        let version = addr_hex(&now.0);
        if reading.active {
            wlog!("network-node: version {} runs the network", version);
        } else {
            wlog!("network-node: version {} is current but not activated: using its handoff until it is", version);
        }
    }
}
