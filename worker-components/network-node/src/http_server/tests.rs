// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! HTTP server tests: shared fixtures (an `AppState` over local secrets; a 4-node PQ committee
//! with epoch keys and pilvi shares), and the `WorkerRequest::PqPrf` topics (wire-formats §3)
//! in `tests/`.

mod client_decoding;
mod preflight;
mod routing;
mod wire_fixture;

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::{to_bytes, Bytes};
use axum::extract::State;
use axum::http::StatusCode;
use tokio::sync::Semaphore;
use vss_common::pke::{Ciphertext, EncryptionKey};
use vss_common::pke_xwing;
use vss_common::AptosRpc;

use super::outcome::Outcome;
use super::request::handle_request;
use super::state::{AppState, SecretsServerState};
use super::status::{NodeStatus, PublicNodeConfig};
use crate::secret_usage;
use crate::secrets::{LocalSecrets, PqShareEntry, SecretsProvider, Snapshot};
use crate::verify::{
    AptosContractId, AptosProofOfPermission, AptosPublicKeyMaterial, AptosSignatureMaterial,
    ContractId, PqPrfRequest, PqPrfRequestPayload, WorkerRequest,
};
use crate::ChainRpcConfig;

fn dummy_rpc(label: &str) -> AptosRpc {
    AptosRpc::new(format!("https://{}.example/v1", label))
}

fn dummy_chain_rpc() -> ChainRpcConfig {
    ChainRpcConfig {
        aptos_mainnet: dummy_rpc("mainnet"),
        aptos_testnet: dummy_rpc("testnet"),
        aptos_localnet: dummy_rpc("localnet"),
        aptos_shelbynet: dummy_rpc("shelbynet"),
        aptos_shelby_private_beta: Some(dummy_rpc("shelby")),
    }
}

fn node_status() -> Arc<NodeStatus> {
    Arc::new(NodeStatus::new(PublicNodeConfig::new("test"), Vec::new()))
}

/// An `AppState` over `local` (dummy chain RPCs that are never reached).
fn app_state_over(local: LocalSecrets) -> AppState {
    AppState {
        provider: Arc::new(SecretsProvider::Local(local)),
        chain_rpc: Arc::new(dummy_chain_rpc()),
        concurrency: Arc::new(Semaphore::new(1)),
        status: node_status(),
    }
}

/// An `AppState` over empty local secrets.
pub(crate) fn app_state() -> AppState {
    app_state_over(LocalSecrets::new())
}

pub(crate) fn secrets_state() -> SecretsServerState {
    SecretsServerState { local: LocalSecrets::new(), status: node_status() }
}

/// The current epoch change (the attempt that set up the current epoch).
const EC: [u8; 32] = [0x07; 32];
/// The previous epoch change (its key is still held during the buffer window).
const PREV_EC: [u8; 32] = [0x06; 32];
const N: usize = 4;
const T: usize = 2;
const F: usize = 1;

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
    envelope_of_bytes(ek, &bcs::to_bytes(&req).unwrap(), ad)
}

/// `hex(BCS(Ciphertext::XWing(Enc(ek, pt, ad))))`.
fn envelope_of_bytes(ek: &pke_xwing::EncryptionKey, pt: &[u8], ad: &[u8]) -> String {
    let ct = pke_xwing::encrypt(ek, pt, ad).unwrap();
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

/// An `AppState` whose local secrets are `snap`'s.
async fn app_state_of(snap: &Snapshot) -> AppState {
    let local = LocalSecrets::new();
    *local.pq_epoch_keys.write().await = (*snap.pq_epoch_keys).clone();
    *local.pq_shares.write().await = (*snap.pq_shares).clone();
    app_state_over(local)
}

async fn post(state: AppState, body: String) -> (StatusCode, String) {
    let resp = handle_request(State(state), Bytes::from(body)).await;
    let status = resp.status();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// Client side: decrypt node `slot`'s response body and parse the partial (wire-formats §3.6).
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
