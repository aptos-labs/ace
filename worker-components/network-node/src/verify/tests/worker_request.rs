// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The outer request enum: variant 4 (`PqPrf`) round-trips byte for byte; every other index is
//! rejected with an error naming it.

use super::payload;
use crate::verify::{WorkerRequest, PQ_PRF_VARIANT};

#[test]
fn pq_prf_is_variant_4_and_round_trips() {
    let inner = bcs::to_bytes(&payload()).unwrap();
    let bytes = bcs::to_bytes(&WorkerRequest::PqPrf(payload())).unwrap();
    assert_eq!(bytes[0] as u32, PQ_PRF_VARIANT);
    assert_eq!(&bytes[1..], &inner[..]);
    let WorkerRequest::PqPrf(decoded) = bcs::from_bytes::<WorkerRequest>(&bytes).unwrap();
    assert_eq!(bcs::to_bytes(&decoded).unwrap(), inner);
}

#[test]
fn other_variants_are_rejected_by_index() {
    let inner = bcs::to_bytes(&payload()).unwrap();
    let names = ["DecryptionBasicFlow", "DecryptionCustomFlow", "ThresholdVrf", "Reconstruction"];
    for (index, name) in names.iter().enumerate() {
        let mut bytes = vec![index as u8];
        bytes.extend(&inner);
        let err = bcs::from_bytes::<WorkerRequest>(&bytes).err().unwrap().to_string();
        assert!(err.contains(&format!("variant {index} ({name}) is not served")), "{err}");
    }
    let mut bytes = vec![5u8];
    bytes.extend(&inner);
    let err = bcs::from_bytes::<WorkerRequest>(&bytes).err().unwrap().to_string();
    assert!(err.contains("variant 5 (unknown)"), "{err}");
}
