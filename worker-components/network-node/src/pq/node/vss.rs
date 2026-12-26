// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Dealer and recipient lifetimes are independent, even in our own session.

use super::*;

pub(super) mod dealer;
mod recipient;

/// One recipient per session (for the positions it serves), plus our own dealer (if any). The
/// parent resolves the dealer's seed binding.
#[derive(Default)]
pub(super) struct Clients {
    dealers: Children,
    recipients: Children,
    stopped: bool,
    #[cfg(test)]
    round: bool,
}

impl Clients {
    pub(super) fn discover(
        &mut self,
        node: &Arc<NodeContext>,
        sessions: &[Addr],
        positions: Positions,
        dealer: Option<Addr>,
    ) {
        if self.stopped {
            return;
        }
        for &id in sessions {
            let node = node.clone();
            #[cfg(test)]
            if self.round {
                self.recipients.start(id, async move {
                    manual::check(recipient::advance(&node, id, positions).await);
                });
                continue;
            }
            self.recipients.start(id, recipient::run(node, id, positions));
        }
        if let Some(id) = dealer {
            let node = node.clone();
            #[cfg(test)]
            if self.round {
                self.dealers.start(id, async move {
                    manual::check(dealer::advance(&node, id).await);
                });
                return;
            }
            self.dealers.start(id, dealer::run(node, id));
        }
    }

    /// Only the first stop needs to clean up the parent's scratch.
    pub(super) async fn stop(&mut self) -> bool {
        if self.stopped {
            return false;
        }
        self.stopped = true;
        tokio::join!(self.dealers.stop(), self.recipients.stop());
        true
    }

    #[cfg(test)]
    pub(super) fn for_round() -> Self {
        Self { round: true, ..Self::default() }
    }

    /// Wait until every launched client is done (they end when their duties do).
    pub(super) async fn finish(&mut self) {
        tokio::join!(self.dealers.finish(), self.recipients.finish());
    }
}
