// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! One protocol session run by itself: what the per-protocol commands start (`pq-vss`, `pq-dkg`,
//! `pq-dkr`), without an epoch change around it. The composite protocols run their parts the same
//! way: a DKG runs the VSS clients of its sessions, as `pq-dkg` does here.
//!
//! The node's state is keyed by the attempt the session names (a DKG or DKR: its
//! `epoch_change` field; a VSS session by itself), and the randomness it deals from is a seed it
//! creates under that attempt if it has none.

use super::*;

/// Which kind of session [`run_session`] takes this node's part in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionRun {
    /// A `pq_vss` session, as its dealer (if it is) and as the holder of its position.
    Vss,
    /// A `pq_dkg` session: dealer and recipient of each of its VSS sessions.
    Dkg,
    /// A `pq_dkr` session: old holder and/or new holder, whichever the node is.
    Dkr,
}

/// Run this node's part of the session `id` until its duties are done.
pub async fn run_session(node: &Arc<NodeContext>, kind: SessionRun, id: Addr) -> Result<()> {
    match kind {
        SessionRun::Vss => vss_session(node, id).await,
        SessionRun::Dkg => {
            let g = node.chain.pq_dkg(&id).await?;
            keys::ensure_epoch_seed(&node.store, &g.epoch_change).await?;
            dkg::run(node.clone(), id).await;
            Ok(())
        }
        SessionRun::Dkr => {
            let d = node.chain.pq_dkr(&id).await?;
            let me = node.me();
            let (old, new) = (d.current_nodes.contains(&me), d.new_nodes.contains(&me));
            if !old && !new {
                bail!("this node is in neither committee of the DKR session");
            }
            tokio::join!(
                async {
                    if old {
                        dkr::source::run(node.clone(), id).await
                    }
                },
                async {
                    if new {
                        dkr::destination::run(node.clone(), id).await
                    }
                },
            );
            Ok(())
        }
    }
}

async fn vss_session(node: &Arc<NodeContext>, id: Addr) -> Result<()> {
    let v = node.chain.pq_vss(&id).await?;
    let me = node.me();
    let Some(position) = v.positions_of(&me).first().copied() else {
        bail!("this node holds no position of the VSS session");
    };
    // The session is its own attempt: that is where the node keeps what it receives and deals.
    node.note_sessions(&id, [id]);
    keys::ensure_epoch_seed(&node.store, &id).await?;
    let dealer = if v.s.dealer == me { node.bind_dealer(&[id], 0, SeedSource::Epoch(id)) } else { None };
    let mut clients = vss::Clients::default();
    clients.discover(node, &[id], position, dealer);
    clients.finish().await;
    Ok(())
}
