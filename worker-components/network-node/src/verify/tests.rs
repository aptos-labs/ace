// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Request wire-format tests: the payload the account signs, and the outer request enum.

mod signed_message;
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
        account_address: [0x12; 32],
        response_enc_key: EncryptionKey::XWing(pke_xwing::EncryptionKey { pk: vec![0x33; 4] }),
    }
}
