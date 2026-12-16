// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `WorkerRequest::PqPrf` (wire-formats §2.9): envelope routing, sit-out errors, the response,
//! client-side robust decoding over every node's response, and the cross-language fixture
//! `test-fixtures/pq-prf-wire-v1.json`.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::{to_bytes, Bytes};
use axum::extract::State;
use axum::http::StatusCode;
use serde_json::{json, Value};
use tokio::sync::RwLock;
use vss_common::pke::{self, Ciphertext, EncryptionKey};
use vss_common::pke_hpke_x25519_chacha20poly1305 as hpke;
use vss_common::pke_xwing;

use super::flows::pq_prf::{partial_bytes, preflight, respond};
use super::outcome::{Outcome, Reason};
use super::request::handle_request;
use super::tests_support::app_state_with_reconstructor;
use crate::secret_usage;
use crate::secrets::{LocalSecrets, PqShareEntry, SecretsProvider, Snapshot};
use crate::verify::{
    pq_prf_request_ad, AptosContractId, AptosProofOfPermission, AptosPublicKeyMaterial,
    AptosSignatureMaterial, ContractId, PqPrfRequest, PqPrfRequestPayload, WorkerRequest,
};

/// The current epoch change (the attempt that set up the current epoch).
const EC: [u8; 32] = [0x07; 32];
/// The previous epoch change (its key is still held during the buffer window).
const PREV_EC: [u8; 32] = [0x06; 32];
const N: usize = 4;
const T: usize = 2;
const F: usize = 1;
const FIXTURE_PATH: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-fixtures/pq-prf-wire-v1.json");

fn epoch_key_seed(ec: &[u8; 32]) -> [u8; 32] {
    [0x10 + ec[0]; 32]
}

fn epoch_key(ec: &[u8; 32]) -> (pke_xwing::EncryptionKey, pke_xwing::DecryptionKey) {
    pke_xwing::keygen_from_seed(&epoch_key_seed(ec))
}

fn response_key() -> (pke_xwing::EncryptionKey, pke_xwing::DecryptionKey) {
    pke_xwing::keygen_from_seed(&[0x22; 32])
}

fn shares() -> (pilvi::PrfKey, Vec<pilvi::Share>) {
    pilvi::deal_from_seed(b"ace-pq-prf-wire-v1", N, T).unwrap()
}

fn keypair_id() -> [u8; 32] {
    [0xab; 32]
}

fn kid_str() -> String {
    format!("0x{}", hex::encode(keypair_id()))
}

fn payload(epoch_change: [u8; 32]) -> PqPrfRequestPayload {
    PqPrfRequestPayload {
        keypair_id: keypair_id(),
        epoch_change,
        contract_id: ContractId::Aptos(AptosContractId {
            chain_id: 4,
            module_addr: [0x0c; 32],
            module_name: "my_app".to_string(),
        }),
        label: b"user-label".to_vec(),
        account_address: [0x0a; 32],
        response_enc_key: EncryptionKey::XWing(response_key().0),
    }
}

/// A well-formed proof whose signature does not verify (enough for wire and routing tests).
fn proof() -> AptosProofOfPermission {
    AptosProofOfPermission {
        user_addr: [0x0a; 32],
        public_key_payload: AptosPublicKeyMaterial::Ed25519([0x01; 32]),
        signature_payload: AptosSignatureMaterial::Ed25519([0x02; 64]),
        full_message: "APTOS\nmessage: pq-prf fixture\nnonce: 0".to_string(),
    }
}

fn request(epoch_change: [u8; 32]) -> PqPrfRequest {
    PqPrfRequest {
        payload: payload(epoch_change),
        auth_proof: proof(),
    }
}

/// `hex(BCS(Ciphertext::XWing(Enc(ek, BCS(WorkerRequest), ad))))`, the HTTP body.
fn envelope(ek: &pke_xwing::EncryptionKey, req: WorkerRequest, ad: &[u8]) -> String {
    let pt = bcs::to_bytes(&req).unwrap();
    let ct = pke_xwing::encrypt(ek, &pt, ad).unwrap();
    hex::encode(bcs::to_bytes(&Ciphertext::XWing(ct)).unwrap())
}

fn entry(share: &pilvi::Share, usage: u64) -> PqShareEntry {
    let bytes = pilvi::serialize_share(share);
    PqShareEntry::new(pilvi::deserialize_share(&bytes).unwrap(), usage)
}

/// Snapshot of node `i`: epoch keys of `EC` (current) and `PREV_EC`, its share under `EC`.
fn snapshot_of(i: usize) -> Snapshot {
    let (_, sh) = shares();
    let keys = vec![(EC, epoch_key(&EC).1), (PREV_EC, epoch_key(&PREV_EC).1)];
    let mut pq = HashMap::new();
    pq.insert(
        (kid_str(), EC),
        entry(&sh[i], secret_usage::USAGE_PILVI_DPRF_13824_Q318),
    );
    Snapshot {
        pq_epoch_keys: Arc::new(keys),
        pq_shares: Arc::new(pq),
        ..Default::default()
    }
}

/// An `AppState` whose local secrets are node 0's snapshot.
async fn app_state(snap: &Snapshot) -> super::state::AppState {
    let local = LocalSecrets::new(Arc::new(RwLock::new(HashMap::new())));
    *local.pq_epoch_keys.write().await = (*snap.pq_epoch_keys).clone();
    *local.pq_shares.write().await = (*snap.pq_shares).clone();
    let mut state = app_state_with_reconstructor(None, None, None);
    state.provider = Arc::new(SecretsProvider::Local(local));
    state
}

async fn post(state: super::state::AppState, body: String) -> (StatusCode, String) {
    let resp = handle_request(State(state), Bytes::from(body)).await;
    let status = resp.status();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// Client side: decrypt node `slot`'s response body and parse the partial (wire-formats §2.9).
fn open_response(body_hex: &str, p: &PqPrfRequestPayload, slot: usize) -> Option<pilvi::Partial> {
    let ct: Ciphertext = bcs::from_bytes(&hex::decode(body_hex).ok()?).ok()?;
    let Ciphertext::XWing(ct) = ct else { return None };
    let pt = pke_xwing::decrypt(&response_key().1, &ct, &p.response_ad()).ok()?;
    let (i, partial) = pilvi::deserialize_partial(&pt).ok()?;
    (i as usize == slot).then_some(partial)
}

fn ok_hex(outcome: Outcome) -> String {
    match outcome {
        Outcome::Ok { share_hex } => share_hex,
        _ => panic!("expected Ok"),
    }
}

// ── Envelope routing ──────────────────────────────────────────────────────────

#[tokio::test]
async fn pq_envelope_opens_with_current_key_and_serves_the_partial() {
    let snap = snapshot_of(1);
    let body = envelope(&epoch_key(&EC).0, WorkerRequest::PqPrf(request(EC)), &pq_prf_request_ad(&EC));
    let ct = hex::decode(&body).unwrap();
    assert_eq!(&ct[..3], &[0x02, 0xe0, 0x08], "scheme 2, ULEB(1120)");
    let mut ctx = Default::default();
    let (req, ec) = super::request::test_open_pq(&snap, &ct, &mut ctx).unwrap_or_else(|_| panic!("open"));
    assert_eq!(ec, EC);
    let e = preflight(&snap, &req.payload, &ec).unwrap_or_else(|_| panic!("preflight"));
    let resp = ok_hex(respond(&req.payload, &e));
    assert_eq!(resp.len(), 2 * 4184, "response body size (wire-formats §2.9)");
    let partial = open_response(&resp, &req.payload, 1).expect("response opens");
    let (_, sh) = shares();
    let y = pilvi::hash_input(&req.payload.derivation_input());
    assert_eq!(partial, pilvi::par_eval(&sh[1], &y));
}

#[tokio::test]
async fn previous_key_opens_but_without_a_share_the_node_sits_out_with_404() {
    let snap = snapshot_of(0);
    let state = app_state(&snap).await;
    let body = envelope(&epoch_key(&PREV_EC).0, WorkerRequest::PqPrf(request(PREV_EC)), &pq_prf_request_ad(&PREV_EC));
    let (status, text) = post(state, body).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let prev = format!("epoch change 0x{}", "06".repeat(32));
    assert!(text.contains("holds no share") && text.contains(&prev), "{text}");
}

#[tokio::test]
async fn epoch_change_mismatch_wrong_ad_and_missing_keys_are_rejected() {
    let snap = snapshot_of(0);
    // The payload names the previous epoch change but the envelope is to the current key: 400.
    let body = envelope(&epoch_key(&EC).0, WorkerRequest::PqPrf(request(PREV_EC)), &pq_prf_request_ad(&EC));
    let (status, text) = post(app_state(&snap).await, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(text.is_empty());

    // The AD names another epoch change: no key opens it, 503 with a body naming the epoch
    // changes held, current first.
    let body = envelope(&epoch_key(&EC).0, WorkerRequest::PqPrf(request(EC)), &pq_prf_request_ad(&PREV_EC));
    let (status, text) = post(app_state(&snap).await, body.clone()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let held = format!("epoch changes held: 0x{}, 0x{}", "07".repeat(32), "06".repeat(32));
    assert!(text.contains(&held), "{text}");

    // A node without any epoch key (its seed was lost): 503, says it sits out.
    let (status, text) = post(app_state(&Snapshot::default()).await, body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(text.contains("holds no post-quantum epoch key"), "{text}");
}

#[tokio::test]
async fn tags_and_envelopes_must_match() {
    let snap = snapshot_of(0);
    // A ThresholdVrf (tag 2) inside a PQ envelope: 400.
    let vrf = crate::verify::ThresholdVrfRequest {
        payload: crate::verify::ThresholdVrfRequestPayload {
            keypair_id: keypair_id(),
            epoch: 1,
            contract_id: payload(EC).contract_id,
            label: b"l".to_vec(),
            account_address: [0x0a; 32],
            response_enc_key: payload(EC).response_enc_key,
        },
        auth_proof: proof(),
    };
    let body = envelope(&epoch_key(&EC).0, WorkerRequest::ThresholdVrf(vrf), &pq_prf_request_ad(&EC));
    let (status, _) = post(app_state(&snap).await, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A PqPrf (tag 4) inside a v1 (HPKE) envelope: 400, empty body like every v1 rejection.
    let (ek, dk) = hpke::keygen();
    let pt = bcs::to_bytes(&WorkerRequest::PqPrf(request(EC))).unwrap();
    let ct = hpke::encrypt(&ek, &pt, b"").unwrap();
    let body = hex::encode(bcs::to_bytes(&Ciphertext::HpkeX25519ChaCha20Poly1305(ct)).unwrap());
    let mut state = app_state(&snap).await;
    let mut dk_bytes = vec![pke::SCHEME_HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305];
    dk_bytes.extend(dk.to_bytes());
    state.pke_dk_bytes = Arc::new(dk_bytes);
    let (status, text) = post(state, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(text.is_empty());

    // v1 rejections are unchanged: garbage body, 400, empty body.
    let (status, text) = post(app_state(&snap).await, "zz".to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(text.is_empty());
}

#[tokio::test]
async fn a_valid_request_reaches_the_policy_check() {
    // Everything but the proof is valid: the request gets past steps 1–2 and fails at the
    // account-proof check (the dummy RPC is unreachable / the signature is bogus): 403.
    let snap = snapshot_of(0);
    let body = envelope(&epoch_key(&EC).0, WorkerRequest::PqPrf(request(EC)), &pq_prf_request_ad(&EC));
    let (status, _) = post(app_state(&snap).await, body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[test]
fn preflight_rejects_wrong_usage_key_scheme_and_contract() {
    let (_, sh) = shares();
    let mut snap = snapshot_of(0);
    let mut pq = HashMap::new();
    pq.insert((kid_str(), EC), entry(&sh[0], secret_usage::USAGE_BLS12381_THRESHOLD_VRF));
    snap.pq_shares = Arc::new(pq);
    assert!(matches!(
        preflight(&snap, &payload(EC), &EC),
        Err(Outcome::Rejected { reason: Reason::BadRequest, .. })
    ));

    let snap = snapshot_of(0);
    let mut p = payload(EC);
    p.response_enc_key = EncryptionKey::HpkeX25519ChaCha20Poly1305(hpke::EncryptionKey { pk: vec![0; 32] });
    assert!(matches!(
        preflight(&snap, &p, &EC),
        Err(Outcome::Rejected { reason: Reason::BadRequest, .. })
    ));

    let mut p = payload(EC);
    // ContractId::Solana { known_chain_name: "devnet", program_id: [1; 32] }, from its BCS.
    let mut solana = vec![1u8, 6];
    solana.extend_from_slice(b"devnet");
    solana.push(32);
    solana.extend_from_slice(&[0x01; 32]);
    p.contract_id = bcs::from_bytes(&solana).unwrap();
    assert!(matches!(p.contract_id, ContractId::Solana(_)));
    assert!(matches!(
        preflight(&snap, &p, &EC),
        Err(Outcome::Rejected { reason: Reason::BadRequest, .. })
    ));

    assert!(matches!(
        preflight(&snap, &payload(EC), &PREV_EC),
        Err(Outcome::RejectedWithBody { reason: Reason::NotFound, .. })
    ));
}

// ── Client side over every node's response ─────────────────────────────────────

#[test]
fn robust_decoding_of_all_responses_gives_the_dealt_key_value() {
    let (key, _) = shares();
    let p = payload(EC);
    let x = p.derivation_input();
    let mut responses: Vec<(u8, pilvi::Partial)> = Vec::new();
    for i in 0..N {
        let snap = snapshot_of(i);
        let e = preflight(&snap, &p, &EC).unwrap_or_else(|_| panic!("preflight"));
        let partial = open_response(&ok_hex(respond(&p, &e)), &p, i).unwrap();
        responses.push((i as u8, partial));
    }
    let expected = pilvi::prf_direct(&key, &pilvi::hash_input(&x));
    let v = pilvi::robust_decode(&responses, N, T, F).unwrap();
    assert_eq!(v.as_bytes(), expected.as_bytes());

    // A response whose header slot is not the responder's committee index is dropped.
    let e1 = preflight(&snapshot_of(1), &p, &EC).unwrap_or_else(|_| panic!("preflight"));
    assert!(open_response(&ok_hex(respond(&p, &e1)), &p, 2).is_none());
    // A response for another request (different label, so different ad_resp) does not open.
    let mut other = payload(EC);
    other.label = b"other".to_vec();
    assert!(open_response(&ok_hex(respond(&other, &e1)), &p, 1).is_none());
    // Another x gives another value.
    let y_other = pilvi::hash_input(&other.derivation_input());
    assert_ne!(pilvi::prf_direct(&key, &y_other).as_bytes(), expected.as_bytes());
}

// ── Cross-language fixture ────────────────────────────────────────────────────

fn eseed(tag: u8) -> [u8; 64] {
    let mut s = [0u8; 64];
    for (k, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(31).wrapping_add(k as u8);
    }
    s
}

/// The fixture as this code produces it (deterministic: `encrypt_derand` with fixed seeds).
fn build_fixture() -> Value {
    let (key, sh) = shares();
    let req = request(EC);
    let p = &req.payload;
    let x = p.derivation_input();
    let (epoch_ek, epoch_dk) = epoch_key(&EC);
    let (resp_ek, resp_dk) = response_key();
    let req_bytes = bcs::to_bytes(&WorkerRequest::PqPrf(request(EC))).unwrap();
    let ad_req = pq_prf_request_ad(&EC);
    let ct_req = pke_xwing::encrypt_derand(&epoch_ek, &req_bytes, &ad_req, &eseed(0)).unwrap();
    let body_req = bcs::to_bytes(&Ciphertext::XWing(ct_req)).unwrap();
    let mut responses = Vec::new();
    let mut parsed = Vec::new();
    for (i, s) in sh.iter().enumerate() {
        let e = entry(s, secret_usage::USAGE_PILVI_DPRF_13824_Q318);
        let partial = partial_bytes(p, &e);
        let es = eseed(1 + i as u8);
        let ct = pke_xwing::encrypt_derand(&resp_ek, &partial, &p.response_ad(), &es).unwrap();
        let body = bcs::to_bytes(&Ciphertext::XWing(ct)).unwrap();
        parsed.push(pilvi::deserialize_partial(&partial).unwrap());
        responses.push(json!({
            "slot": i,
            "partial_hex": hex::encode(&partial),
            "eseed_hex": hex::encode(es),
            "body_hex": hex::encode(body),
        }));
    }
    let v = pilvi::robust_decode(&parsed, N, T, F).unwrap();
    assert_eq!(v.as_bytes(), pilvi::prf_direct(&key, &pilvi::hash_input(&x)).as_bytes());
    let contract = match &p.contract_id {
        ContractId::Aptos(c) => c,
        _ => unreachable!(),
    };
    json!({
        "description": "WorkerRequest::PqPrf (tag 4) request and responses, wire-formats.md §2.9. \
            Generated by network-node http_server::tests_pq_prf (regenerate_pq_prf_wire_fixture). \
            X-Wing keys are keygen_from_seed(seed); ciphertexts are encrypt_derand(eseed). \
            Shares are pilvi::deal_from_seed(\"ace-pq-prf-wire-v1\", 4, 2) (test dealer).",
        "n": N, "t": T, "f": F,
        "epoch_change_hex": hex::encode(EC),
        "epoch_key_seed_hex": hex::encode(epoch_key_seed(&EC)),
        "epoch_ek_bcs_hex": hex::encode(bcs::to_bytes(&EncryptionKey::XWing(epoch_ek)).unwrap()),
        "epoch_dk_inner_hex": hex::encode(epoch_dk.to_bytes()),
        "response_key_seed_hex": hex::encode([0x22u8; 32]),
        "response_ek_bcs_hex": hex::encode(bcs::to_bytes(&EncryptionKey::XWing(resp_ek)).unwrap()),
        "response_dk_inner_hex": hex::encode(resp_dk.to_bytes()),
        "payload": {
            "keypair_id_hex": hex::encode(p.keypair_id),
            "epoch_change_hex": hex::encode(p.epoch_change),
            "chain_id": contract.chain_id,
            "module_addr_hex": hex::encode(contract.module_addr),
            "module_name": contract.module_name,
            "label_hex": hex::encode(&p.label),
            "account_address_hex": hex::encode(p.account_address),
        },
        "payload_bcs_hex": hex::encode(bcs::to_bytes(p).unwrap()),
        "auth_proof_bcs_hex": hex::encode(bcs::to_bytes(&req.auth_proof).unwrap()),
        "webauthn_challenge_hex": hex::encode(p.to_webauthn_challenge().unwrap()),
        "derivation_input_hex": hex::encode(&x),
        "request_bcs_hex": hex::encode(&req_bytes),
        "request_ad_hex": hex::encode(&ad_req),
        "request_eseed_hex": hex::encode(eseed(0)),
        "request_body_hex": hex::encode(body_req),
        "response_ad_hex": hex::encode(p.response_ad()),
        "responses": responses,
        "prf_value_hex": hex::encode(v.as_bytes()),
        "output_hex": hex::encode(pilvi::derive_output(&v, &x)),
    })
}

#[test]
fn pq_prf_wire_fixture_matches() {
    let on_disk: Value = serde_json::from_str(
        &std::fs::read_to_string(FIXTURE_PATH).expect("test-fixtures/pq-prf-wire-v1.json"),
    )
    .unwrap();
    assert_eq!(on_disk, build_fixture(), "regenerate with `cargo test -p network-node regenerate_pq_prf_wire_fixture -- --ignored`");
    // The worker opens the fixture's request with the epoch key.
    let snap = Snapshot { pq_epoch_keys: Arc::new(vec![(EC, epoch_key(&EC).1)]), ..Default::default() };
    let ct = hex::decode(on_disk["request_body_hex"].as_str().unwrap()).unwrap();
    let mut ctx = Default::default();
    let (req, ec) = super::request::test_open_pq(&snap, &ct, &mut ctx).unwrap_or_else(|_| panic!("open"));
    assert_eq!(ec, EC);
    assert_eq!(hex::encode(bcs::to_bytes(&req.payload).unwrap()), on_disk["payload_bcs_hex"].as_str().unwrap());
}

/// cargo test -p network-node regenerate_pq_prf_wire_fixture -- --ignored
#[test]
#[ignore]
fn regenerate_pq_prf_wire_fixture() {
    let fx = build_fixture();
    std::fs::write(FIXTURE_PATH, serde_json::to_string_pretty(&fx).unwrap() + "\n").unwrap();
}
