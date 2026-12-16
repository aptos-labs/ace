// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Request wire-format tests: the payload layout and derivation input, the outer request enum,
//! and the app hook's view call.

mod hook;
mod payload_layout;
mod worker_request;

use super::{AptosContractId, ContractId, PqPrfRequestPayload};
use vss_common::pke::EncryptionKey;
use vss_common::pke_xwing;

/// A hand-built Aptos payload (every field a distinct byte pattern).
fn payload() -> PqPrfRequestPayload {
    PqPrfRequestPayload {
        keypair_id: [0xab; 32],
        epoch_change: [0xef; 32],
        contract_id: ContractId::Aptos(AptosContractId {
            chain_id: 4,
            module_addr: [0xcd; 32],
            module_name: "my_module".to_string(),
        }),
        label: vec![0x01, 0x02, 0x03, 0x04],
        response_enc_key: EncryptionKey::XWing(pke_xwing::EncryptionKey { pk: vec![0x33; 4] }),
        proof: vec![0x55, 0x66, 0x77],
    }
}
