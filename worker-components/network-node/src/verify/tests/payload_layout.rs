// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The payload's BCS and the derivation input `x`, pinned literally: the TS SDK builds the same
//! bytes, and `x` decides which PRF value a request gets.

use super::payload;

/// `contract_id` (tag 0 Aptos): chain_id 0x04, module_addr 32×0xcd, module_name "my_module".
const CONTRACT: &str = concat!(
    "00",
    "04",
    "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
    "096d795f6d6f64756c65",
);

#[test]
fn payload_bcs_known_answer() {
    let expected = [
        "abababababababababababababababababababababababababababababababab", // keypair_id
        "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef", // epoch_change
        CONTRACT,
        "0401020304",   // label: ULEB(4) 01 02 03 04
        "020433333333", // response_enc_key: tag 2 (X-Wing), ULEB(4) 4×0x33
        "03556677",     // proof: ULEB(3) 55 66 77
    ]
    .concat();
    assert_eq!(hex::encode(bcs::to_bytes(&payload()).unwrap()), expected);
}

#[test]
fn derivation_input_known_answer() {
    let expected = [
        "12",                                   // ULEB(18)
        "4143452d50515052462d76312f696e707574", // "ACE-PQPRF-v1/input"
        "abababababababababababababababababababababababababababababababab", // keypair_id
        CONTRACT,
        "0401020304", // label
    ]
    .concat();
    assert_eq!(hex::encode(payload().derivation_input()), expected);
}

#[test]
fn derivation_input_ignores_epoch_change_response_key_and_proof() {
    let mut other = payload();
    other.epoch_change = [0x01; 32];
    other.response_enc_key = vss_common::pke::EncryptionKey::XWing(vss_common::pke_xwing::EncryptionKey { pk: vec![0x44; 4] });
    other.proof = vec![0x99];
    assert_eq!(other.derivation_input(), payload().derivation_input());
    assert_ne!(other.response_ad(), payload().response_ad());
}
