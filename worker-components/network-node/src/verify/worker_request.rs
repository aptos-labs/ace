// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The outer request enum. BCS encodes an enum as `uleb128(variant index) ‖ fields`. The node
//! serves variant 4 (`PqPrf`) only; any other index is rejected when decoding, with an error
//! naming the index.

use std::fmt;

use serde::de::{self, Deserializer, EnumAccess, VariantAccess, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use super::PqPrfRequestPayload;

/// BCS variant index of [`WorkerRequest::PqPrf`] (fixed by the wire format).
pub const PQ_PRF_VARIANT: u32 = 4;

/// Top-level request body, carried inside the X-Wing request envelope addressed to the node's
/// epoch key (`docs/auditor/wire-formats.md` §3.1, §3.3).
pub enum WorkerRequest {
    /// Variant 4.
    PqPrf(PqPrfRequestPayload),
}

impl Serialize for WorkerRequest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            WorkerRequest::PqPrf(req) => {
                s.serialize_newtype_variant("WorkerRequest", PQ_PRF_VARIANT, "PqPrf", req)
            }
        }
    }
}

/// Variant names by index, as the TS SDK declares them.
const VARIANTS: &[&str] = &[
    "DecryptionBasicFlow",
    "DecryptionCustomFlow",
    "ThresholdVrf",
    "Reconstruction",
    "PqPrf",
];

impl<'de> Deserialize<'de> for WorkerRequest {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_enum("WorkerRequest", VARIANTS, RequestVisitor)
    }
}

struct RequestVisitor;

impl<'de> Visitor<'de> for RequestVisitor {
    type Value = WorkerRequest;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a WorkerRequest")
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<WorkerRequest, A::Error> {
        let (index, variant): (u32, A::Variant) = data.variant()?;
        if index != PQ_PRF_VARIANT {
            let name = VARIANTS.get(index as usize).copied().unwrap_or("unknown");
            return Err(de::Error::custom(format!(
                "WorkerRequest variant {index} ({name}) is not served by this node; only PqPrf \
                 (variant {PQ_PRF_VARIANT}) is"
            )));
        }
        variant.newtype_variant().map(WorkerRequest::PqPrf)
    }
}
