// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use vss_common::crypto::try_pke_encrypt;
use vss_common::pke::EncryptionKey;

use super::super::outcome::{Outcome, Reason};
use crate::secrets::ShareEntry;

pub(crate) fn derive_tibe_share_and_respond(
    entry: &ShareEntry,
    identity: &[u8],
    response_enc_key: &EncryptionKey,
    primitive: u8,
) -> Outcome {
    let share_hex = match crate::crypto::partial_extract_idk_share(
        primitive,
        identity,
        &entry.scalar_le32,
        entry.eval_point,
    ) {
        Ok(s) => s,
        Err(e) => return internal(format!("partial_extract_idk_share: {:#}", e)),
    };
    let share_bytes = match hex::decode(&share_hex) {
        Ok(b) => b,
        Err(e) => return internal(format!("hex decode of share: {}", e)),
    };
    encrypt_response_bytes(response_enc_key, &share_bytes)
}

pub(crate) fn encrypt_response_bytes(
    response_enc_key: &EncryptionKey,
    share_bytes: &[u8],
) -> Outcome {
    let resp_ct = match try_pke_encrypt(response_enc_key, share_bytes) {
        Ok(ct) => ct,
        Err(e) => return internal(format!("encrypt response: {:#}", e)),
    };
    match bcs::to_bytes(&resp_ct) {
        Ok(b) => Outcome::Ok {
            share_hex: hex::encode(b),
        },
        Err(e) => internal(format!("bcs encode response: {}", e)),
    }
}

fn internal(detail: String) -> Outcome {
    Outcome::Rejected {
        reason: Reason::Internal,
        detail: Some(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vss_common::pke::{self, SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305};
    use vss_common::pke_xwing;

    #[test]
    fn xwing_response_key_round_trips() {
        let (ek, dk) = pke_xwing::keygen();
        let out = encrypt_response_bytes(&EncryptionKey::XWing(ek), b"share-bytes");
        let Outcome::Ok { share_hex } = out else { panic!("expected Ok") };
        let mut dk_bytes = vec![SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305];
        dk_bytes.extend(dk.to_bytes());
        let pt = pke::pke_decrypt_bytes(&dk_bytes, &hex::decode(share_hex).unwrap()).unwrap();
        assert_eq!(pt, b"share-bytes");
    }

    #[test]
    fn invalid_xwing_response_key_is_rejected_not_panicking() {
        let (mut ek, _) = pke_xwing::keygen();
        ek.pk[0] = 0xff;
        ek.pk[1] |= 0x0f; // ML-KEM coefficient >= q
        let out = encrypt_response_bytes(&EncryptionKey::XWing(ek), b"x");
        assert!(matches!(out, Outcome::Rejected { reason: Reason::Internal, .. }));
        let short = pke_xwing::EncryptionKey { pk: vec![0u8; 32] };
        let out = encrypt_response_bytes(&EncryptionKey::XWing(short), b"x");
        assert!(matches!(out, Outcome::Rejected { reason: Reason::Internal, .. }));
    }
}
