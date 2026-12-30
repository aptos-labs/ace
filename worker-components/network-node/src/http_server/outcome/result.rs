// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use super::Reason;

pub(crate) enum Outcome {
    Ok {
        share_hex: String,
    },
    Rejected {
        reason: Reason,
        detail: Option<String>,
    },
    /// A rejection whose `body` (plain text, never secret) is returned to the client, so it can
    /// tell a node that sits out from a broken one (wire-formats §3.5: no epoch key, no share)
    /// or learn why its request was refused. `Rejected` answers with an empty body.
    RejectedWithBody {
        reason: Reason,
        detail: Option<String>,
        body: String,
    },
}
