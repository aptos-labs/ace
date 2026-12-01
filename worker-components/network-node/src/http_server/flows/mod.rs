// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

mod basic;
mod custom;
mod reconstruction;
mod timing;
mod vrf;
mod vrf_share;

use super::outcome::{Outcome, Reason};
use crate::secrets::ShareEntry;

pub(crate) use basic::handle_basic_flow;
pub(crate) use custom::handle_custom_flow;
pub(crate) use reconstruction::handle_reconstruction;
pub(crate) use vrf::handle_threshold_vrf;

fn forbidden(e: anyhow::Error) -> Outcome {
    Outcome::Rejected {
        reason: Reason::Forbidden,
        detail: Some(format!("{:#}", e)),
    }
}

fn expired_share(entry: &ShareEntry) -> Option<Outcome> {
    (!entry.is_live()).then(|| Outcome::Rejected {
        reason: Reason::NotFound,
        detail: Some("share expired while verifying the request".to_string()),
    })
}
