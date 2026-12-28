// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! What the PQ PRF flow checks before it evaluates: usage, response key scheme, contract
//! chain, share held.

use vss_common::pke_hpke_x25519_chacha20poly1305 as hpke;

use super::*;
use crate::http_server::flows::pq_prf::preflight;
use crate::http_server::outcome::Reason;

#[tokio::test]
async fn preflight_rejects_wrong_usage_key_scheme_and_contract() {
    // A share whose secret's usage (4) does not allow the PQ PRF.
    let (_, sh) = shares();
    let mut secrets = secrets_of(0);
    let mut pq = HashMap::new();
    pq.insert(SESSION, entry(&sh[0], 4));
    secrets.shares = pq;
    assert!(matches!(
        preflight(&secrets, &payload(EC), &index_of(&secrets).await).await,
        Err(Outcome::Rejected { reason: Reason::BadRequest, .. })
    ));

    let secrets = secrets_of(0);
    let mut p = payload(EC);
    p.response_enc_key = EncryptionKey::HpkeX25519ChaCha20Poly1305(hpke::EncryptionKey { pk: vec![0; 32] });
    assert!(matches!(
        preflight(&secrets, &p, &index_of(&secrets).await).await,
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
        preflight(&secrets, &p, &index_of(&secrets).await).await,
        Err(Outcome::Rejected { reason: Reason::BadRequest, .. })
    ));

    assert!(matches!(
        preflight(&secrets, &payload(EC), &secrets.epoch_index(EPOCH - 1).await.unwrap().unwrap()).await,
        Err(Outcome::RejectedWithBody { reason: Reason::NotFound, .. })
    ));
}
