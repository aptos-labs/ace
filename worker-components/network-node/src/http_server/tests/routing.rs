// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `POST /` envelope routing: which key opens a request, and what is rejected before the
//! policy check.

use axum::http::StatusCode;
use vss_common::pke_hpke_x25519_chacha20poly1305 as hpke;

use super::*;
use crate::http_server::flows::pq_prf::{preflight, respond};
use crate::verify::pq_prf_request_ad;

#[tokio::test]
async fn pq_envelope_opens_with_current_key_and_serves_the_partial() {
    let secrets = secrets_of(1);
    let body = envelope(&epoch_key(&EC).0, WorkerRequest::PqPrf(payload(EC)), &pq_prf_request_ad(&EC));
    let ct = hex::decode(&body).unwrap();
    assert_eq!(&ct[..8], &EPOCH.to_le_bytes(), "the epoch, u64 little endian");
    assert_eq!(&ct[8..11], &[0x02, 0xe0, 0x08], "scheme 2, ULEB(1120)");
    let mut ctx = Default::default();
    let (req, index) = crate::http_server::request::test_open_pq(&secrets, &ct, &mut ctx).await.unwrap_or_else(|_| panic!("open"));
    assert_eq!(index.epoch_change, EC);
    let e = preflight(&secrets, &req, &index).await.unwrap_or_else(|_| panic!("preflight"));
    let resp = ok_hex(respond(&req, &e));
    assert_eq!(resp.len(), 2 * 4184, "response body size (wire-formats §3.5)");
    let partial = open_response(&resp, &req, 1).expect("response opens");
    let (_, sh) = shares();
    let y = pilvi::hash_input(&req.derivation_input());
    assert_eq!(partial, pilvi::par_eval(&sh[1], &y));
}

#[tokio::test]
async fn previous_key_opens_but_without_a_share_the_node_sits_out_with_404() {
    let state = app_state_of(secrets_of(0));
    let body = envelope_at(EPOCH - 1, &epoch_key(&PREV_EC).0, WorkerRequest::PqPrf(payload(PREV_EC)), &pq_prf_request_ad(&PREV_EC));
    let (status, text) = post(state, body).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let prev = format!("epoch change 0x{}", "06".repeat(32));
    assert!(text.contains("holds no share") && text.contains(&prev), "{text}");
}

#[tokio::test]
async fn epoch_change_mismatch_wrong_ad_and_missing_keys_are_rejected() {
        // The payload names the previous epoch change but the envelope is to the current key: 400.
    let body = envelope(&epoch_key(&EC).0, WorkerRequest::PqPrf(payload(PREV_EC)), &pq_prf_request_ad(&EC));
    let (status, text) = post(app_state_of(secrets_of(0)), body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(text.is_empty());

    // The AD names another epoch change than the epoch's: the envelope does not open, 400.
    let body = envelope(&epoch_key(&EC).0, WorkerRequest::PqPrf(payload(EC)), &pq_prf_request_ad(&PREV_EC));
    let (status, text) = post(app_state_of(secrets_of(0)), body.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(text.is_empty());

    // An epoch this node does not serve (no index entry), or a node without any epoch key (its
    // seed was lost): 503, says it sits out.
    let body = envelope_at(EPOCH + 5, &epoch_key(&EC).0, WorkerRequest::PqPrf(payload(EC)), &pq_prf_request_ad(&EC));
    let (status, text) = post(app_state_of(secrets_of(0)), body.clone()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(text.contains("holds no post-quantum epoch key for epoch 8"), "{text}");
    let (status, text) = post(app_state_of(FixedSecrets::default()), body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(text.contains("holds no post-quantum epoch key"), "{text}");
}

#[tokio::test]
async fn only_pq_prf_requests_in_pq_envelopes_are_served() {
        // Another WorkerRequest variant (2, ThresholdVrf) inside a PQ envelope: 400, the body names it.
    let mut other = vec![2u8];
    other.extend(bcs::to_bytes(&payload(EC)).unwrap());
    let body = envelope_of_bytes(&epoch_key(&EC).0, &other, &pq_prf_request_ad(&EC));
    let (status, text) = post(app_state_of(secrets_of(0)), body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(text.contains("variant 2 (ThresholdVrf) is not served"), "{text}");

    // A PqPrf inside an HPKE (scheme 1) envelope: 400, the body says PQ only.
    let (ek, _) = hpke::keygen();
    let pt = bcs::to_bytes(&WorkerRequest::PqPrf(payload(EC))).unwrap();
    let ct = hpke::encrypt(&ek, &pt, b"").unwrap();
    let body = hex::encode(
        bcs::to_bytes(&PqEnvelope { epoch: EPOCH, ct: Ciphertext::HpkeX25519ChaCha20Poly1305(ct) }).unwrap(),
    );
    let (status, text) = post(app_state_of(secrets_of(0)), body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(text.contains("post-quantum requests only"), "{text}");

    // A body that is not hex: 400, empty body.
    let (status, text) = post(app_state_of(secrets_of(0)), "zz".to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(text.is_empty());
}

#[tokio::test]
async fn a_valid_request_reaches_the_policy_check() {
    // The request gets past steps 1–2 and fails at the app's hook (the dummy RPC is
    // unreachable): 403.
        let body = envelope(&epoch_key(&EC).0, WorkerRequest::PqPrf(payload(EC)), &pq_prf_request_ad(&EC));
    let (status, _) = post(app_state_of(secrets_of(0)), body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
