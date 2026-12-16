// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[derive(Copy, Clone)]
pub(crate) enum Flow {
    Unknown,
    PqPrf,
}

impl Flow {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Flow::Unknown => "?",
            Flow::PqPrf => "pq_prf",
        }
    }
}
