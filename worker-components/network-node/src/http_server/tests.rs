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
use super::state::{AppState, PullServerState};
use super::status::{NodeStatus, PublicNodeConfig};
use crate::secret_usage;
use crate::secrets::{PqShareEntry, RequestSecrets};
use ace_state_store::EpochIndex;
use crate::verify::{AptosContractId, ContractId, PqEnvelope, PqPrfRequestPayload, WorkerRequest};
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

/// Secrets held in memory: the epoch keys and shares a test gives a node.
#[derive(Default)]
pub(crate) struct FixedSecrets {
    pub epochs: HashMap<u64, EpochIndex>,
    pub keys: Vec<([u8; 32], pke_xwing::DecryptionKey)>,
    /// By producing session.
    pub shares: HashMap<[u8; 32], PqShareEntry>,
}

#[async_trait::async_trait]
impl RequestSecrets for FixedSecrets {
    async fn epoch_index(&self, epoch: u64) -> anyhow::Result<Option<EpochIndex>> {
        Ok(self.epochs.get(&epoch).cloned())
    }

    async fn epoch_dk(&self, ec: &[u8; 32]) -> anyhow::Result<Option<Arc<pke_xwing::DecryptionKey>>> {
        Ok(self.keys.iter().find(|(e, _)| e == ec).map(|(_, dk)| Arc::new(dk.clone())))
    }

    async fn share(&self, session: &[u8; 32]) -> anyhow::Result<Option<PqShareEntry>> {
        Ok(self.shares.get(session).cloned())
    }
}

/// An `AppState` over `secrets` (dummy chain RPCs that are never reached).
fn app_state_over(secrets: Option<Arc<dyn RequestSecrets>>) -> AppState {
    AppState {
        secrets,
        chain_rpc: Arc::new(dummy_chain_rpc()),
        concurrency: Arc::new(Semaphore::new(1)),
        status: node_status(),
    }
}

/// An `AppState` over no secrets.
pub(crate) fn app_state() -> AppState {
    app_state_over(Some(Arc::new(FixedSecrets::default())))
}

pub(crate) fn pull_state() -> PullServerState {
    PullServerState { status: node_status() }
}

/// The current epoch, and the epoch change that set it up.
const EPOCH: u64 = 3;
const EC: [u8; 32] = [0x07; 32];
/// The previous epoch change (its key is still held during its serve window).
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

/// The session whose output is the node's share of `keypair_id()` in epoch `EPOCH`.
const SESSION: [u8; 32] = [0x5e; 32];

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
        response_enc_key: EncryptionKey::XWing(response_key().0),
        proof: vec![0x5c; 64],
    }
}

/// `hex(BCS(PqEnvelope { EPOCH, XWing(Enc(ek, BCS(WorkerRequest), ad)) }))`, the HTTP body.
fn envelope(ek: &pke_xwing::EncryptionKey, req: WorkerRequest, ad: &[u8]) -> String {
    envelope_of_bytes(ek, &bcs::to_bytes(&req).unwrap(), ad)
}

/// [`envelope`] for another epoch than `EPOCH`.
fn envelope_at(epoch: u64, ek: &pke_xwing::EncryptionKey, req: WorkerRequest, ad: &[u8]) -> String {
    let ct = pke_xwing::encrypt(ek, &bcs::to_bytes(&req).unwrap(), ad).unwrap();
    hex::encode(bcs::to_bytes(&PqEnvelope { epoch, ct: Ciphertext::XWing(ct) }).unwrap())
}

/// `hex(BCS(PqEnvelope { EPOCH, XWing(Enc(ek, pt, ad)) }))`.
fn envelope_of_bytes(ek: &pke_xwing::EncryptionKey, pt: &[u8], ad: &[u8]) -> String {
    let ct = pke_xwing::encrypt(ek, pt, ad).unwrap();
    hex::encode(bcs::to_bytes(&PqEnvelope { epoch: EPOCH, ct: Ciphertext::XWing(ct) }).unwrap())
}

fn entry(share: &pilvi::Share, usage: u64) -> PqShareEntry {
    let bytes = pilvi::serialize_share(share);
    PqShareEntry::new(pilvi::deserialize_share(&bytes).unwrap(), usage)
}

/// The secrets of node `i`: epoch keys of `EC` (current) and `PREV_EC`, its share under `EC`.
fn secrets_of(i: usize) -> FixedSecrets {
    let (_, sh) = shares();
    let mut pq = HashMap::new();
    pq.insert(SESSION, entry(&sh[i], secret_usage::USAGE_PILVI_DPRF_13824_Q318));
    FixedSecrets {
        epochs: HashMap::from([
            (EPOCH, EpochIndex { epoch_change: EC, secrets: vec![(keypair_id(), SESSION)] }),
            (EPOCH - 1, EpochIndex { epoch_change: PREV_EC, secrets: vec![] }),
        ]),
        keys: vec![(EC, epoch_key(&EC).1), (PREV_EC, epoch_key(&PREV_EC).1)],
        shares: pq,
    }
}

/// An `AppState` over `secrets`.
fn app_state_of(secrets: FixedSecrets) -> AppState {
    app_state_over(Some(Arc::new(secrets)))
}

/// What the node serves for `EPOCH`.
async fn index_of(secrets: &FixedSecrets) -> EpochIndex {
    secrets.epoch_index(EPOCH).await.unwrap().unwrap()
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
