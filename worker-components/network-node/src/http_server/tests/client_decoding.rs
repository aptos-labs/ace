// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Client side: robust decoding over every node's response gives the dealt key's value.

use super::*;
use crate::http_server::flows::pq_prf::{preflight, respond};

#[tokio::test]
async fn robust_decoding_of_all_responses_gives_the_dealt_key_value() {
    let (key, _) = shares();
    let p = payload(EC);
    let x = p.derivation_input();
    let mut responses: Vec<(u8, pilvi::Partial)> = Vec::new();
    for i in 0..N {
        let secrets = secrets_of(i);
        let e = preflight(&secrets, &p, &index_of(&secrets).await).await.unwrap_or_else(|_| panic!("preflight"));
        let partial = open_response(&ok_hex(respond(&p, &e)), &p, i).unwrap();
        responses.push((i as u8, partial));
    }
    let expected = pilvi::prf_direct(&key, &pilvi::hash_input(&x));
    let v = pilvi::robust_decode(&responses, N, T, F).unwrap();
    assert_eq!(v.as_bytes(), expected.as_bytes());

    // A response whose header slot is not the responder's committee index is dropped.
    let s1 = secrets_of(1);
    let e1 = preflight(&s1, &p, &index_of(&s1).await).await.unwrap_or_else(|_| panic!("preflight"));
    assert!(open_response(&ok_hex(respond(&p, &e1)), &p, 2).is_none());
    // A response for another request (different label, so different ad_resp) does not open.
    let mut other = payload(EC);
    other.label = b"other".to_vec();
    assert!(open_response(&ok_hex(respond(&other, &e1)), &p, 1).is_none());
    // Another x gives another value.
    let y_other = pilvi::hash_input(&other.derivation_input());
    assert_ne!(pilvi::prf_direct(&key, &y_other).as_bytes(), expected.as_bytes());
}
