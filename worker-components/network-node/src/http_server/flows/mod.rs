// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

pub(crate) mod pq_prf;

use super::outcome::{Outcome, Reason};

pub(crate) use pq_prf::handle_pq_prf;

fn forbidden(e: anyhow::Error) -> Outcome {
    Outcome::Rejected {
        reason: Reason::Forbidden,
        detail: Some(format!("{:#}", e)),
    }
}
