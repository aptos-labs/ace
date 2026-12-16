// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The exact `"0x" ‖ hex(BCS(payload))` string a wallet signs. The worker rebuilds it from the
//! request and looks for it in the signed `fullMessage`; if the BCS layout drifts, no wallet
//! signature verifies, so the expected hex is pinned literally.

use super::payload;
use crate::verify::shared::aptos::AptosPayloadBinding;

#[test]
fn signed_message_hex_aptos_known_answer() {
    // BCS layout:
    //   keypair_id [32]     = 32×0xab
    //   epoch_change [32]   = 32×0xef
    //   contract_id (tag=0 Aptos)
    //     chain_id (u8)     = 0x04
    //     module_addr [32]  = 32×0xcd
    //     module_name       = ULEB(9) "my_module"
    //   label (vec<u8>)     = ULEB(4) 0x01 0x02 0x03 0x04
    //   account_address [32] = 32×0x12
    //   response_enc_key (tag=2 XWing)
    //     pk                = ULEB(4) 4×0x33
    let expected = concat!(
        "0x",
        "abababababababababababababababababababababababababababababababab",
        "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef",
        "00",
        "04",
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        "096d795f6d6f64756c65",
        "0401020304",
        "1212121212121212121212121212121212121212121212121212121212121212",
        "02",
        "0433333333",
    );
    assert_eq!(payload().to_signed_message_hex().unwrap(), expected);
}
