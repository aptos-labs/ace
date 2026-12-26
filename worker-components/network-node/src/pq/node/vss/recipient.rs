// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Starts the recipient client ([`super::super::super::recipient`]) of one VSS session with this
//! node's handles.

use super::*;

pub(super) async fn run(node: Arc<NodeContext>, id: Addr, positions: Positions) {
    match node.recipient_for(id, positions).await {
        Ok(Some(r)) => {
            let _ = r.run(id).await;
        }
        Ok(None) => {}
        Err(e) => wlog!("pq: [vss recipient {}] {:#}", short(&id), e),
    }
}

/// One step of the recipient (the simulator advances rounds by hand).
#[cfg(test)]
pub(super) async fn advance(node: &Arc<NodeContext>, id: Addr, positions: Positions) -> Result<bool> {
    match node.recipient_for(id, positions).await? {
        Some(r) => r.advance(&id).await,
        None => Ok(true),
    }
}
