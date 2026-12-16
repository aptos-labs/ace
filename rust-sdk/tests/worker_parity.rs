// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Golden-constant / wire parity between `ace-sdk` and the worker components. These tests are the
//! contract that lets `worker-components/*` adopt `ace-sdk` (phase 4) without changing a single
//! byte on the wire: every primitive both sides implement must agree on identical inputs, and
//! every artifact the worker produces must verify/decrypt in the SDK.

use ace_sdk::group::bls12381fr::{eval_poly, fr_from_le_bytes, fr_to_le_bytes, Fr};
use ace_sdk::group::{bls12381g1, bls12381g2, Element};
use ace_sdk::wire::Wire;
use ace_sdk::{network, pke, utils};
use ark_ff::UniformRand;

fn rand_fr() -> Fr {
    Fr::rand(&mut rand::thread_rng())
}

#[test]
fn fr_encoding_and_poly_eval_agree() {
    for _ in 0..8 {
        let f = rand_fr();
        assert_eq!(vss_common::crypto::fr_to_le_bytes(f), fr_to_le_bytes(&f));
        let b = fr_to_le_bytes(&f);
        assert_eq!(
            vss_common::crypto::fr_from_le_bytes(b),
            fr_from_le_bytes(&b).unwrap()
        );
    }
    let coefs = [rand_fr(), rand_fr(), rand_fr()];
    for x in 1..=5u64 {
        assert_eq!(
            vss_common::crypto::poly_eval(&coefs, Fr::from(x)),
            eval_poly(&coefs, Fr::from(x))
        );
    }
}

#[test]
fn group_point_encodings_agree() {
    for _ in 0..4 {
        let s = rand_fr();
        // generator-based
        let sdk_g1 = bls12381g1::generator().scale(&bls12381g1::PrivateScalar::from_fr(s));
        assert_eq!(
            vss_common::crypto::g1_compressed(s).to_vec(),
            sdk_g1.raw_bytes()
        );
        // arbitrary base
        let base1 = bls12381g1::generator().scale(&bls12381g1::PrivateScalar::from_fr(rand_fr()));
        let w1 = vss_common::crypto::g1_compressed_with_base(s, &base1.raw_bytes()).unwrap();
        assert_eq!(
            w1.to_vec(),
            base1
                .scale(&bls12381g1::PrivateScalar::from_fr(s))
                .raw_bytes()
        );
        let base2 = bls12381g2::generator().scale(&bls12381g2::PrivateScalar::from_fr(rand_fr()));
        let w2 = vss_common::crypto::g2_compressed_with_base(s, &base2.raw_bytes()).unwrap();
        assert_eq!(
            w2.to_vec(),
            base2
                .scale(&bls12381g2::PrivateScalar::from_fr(s))
                .raw_bytes()
        );
    }
    // tagged Element BCS == worker BcsElement BCS
    let p = bls12381g2::generator();
    let worker = vss_common::group::BcsElement::Bls12381G2(vss_common::group::BcsPublicPoint {
        point: p.raw_bytes(),
    });
    assert_eq!(
        bcs::to_bytes(&worker).unwrap(),
        Element::Bls12381G2(p).to_bytes()
    );
    assert_eq!(
        vss_common::crypto::group_identity_compressed(
            network::PRIMITIVE_BFIBE_BLS12381_SHORTPK_OTP_HMAC
        )
        .unwrap(),
        bls12381g1::PublicPoint {
            pt: Default::default()
        }
        .raw_bytes()
    );
}

#[test]
fn kdf_and_hmac_agree() {
    let seed = [3u8; 40];
    for len in [1usize, 31, 32, 33, 100] {
        assert_eq!(
            vss_common::crypto::kdf(&seed, b"dst", len),
            utils::kdf(&seed, b"dst", len)
        );
    }
    let key = [9u8; 32];
    assert_eq!(
        vss_common::crypto::hmac_sha3_256(&key, b"msg"),
        utils::hmac_sha3_256(&key, b"msg")
    );
}

#[test]
fn pke_interop_both_directions() {
    // SDK key, worker encrypts, SDK decrypts -- and the reverse -- for both PKE schemes.
    for scheme in [
        pke::SCHEME_ELGAMAL_OTP_RISTRETTO255,
        pke::SCHEME_HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305,
    ] {
        let dk = pke::keygen(scheme).unwrap();
        let ek = pke::derive_encryption_key(&dk);
        let worker_ek: vss_common::pke::EncryptionKey = bcs::from_bytes(&ek.to_bytes()).unwrap();
        // key encodings agree
        assert_eq!(bcs::to_bytes(&worker_ek).unwrap(), ek.to_bytes());
        // worker -> SDK
        let ct_w = vss_common::crypto::pke_encrypt(&worker_ek, b"from worker");
        let ct_sdk = pke::Ciphertext::from_bytes(&bcs::to_bytes(&ct_w).unwrap()).unwrap();
        assert_eq!(pke::decrypt(&dk, &ct_sdk).unwrap(), b"from worker");
        // SDK -> worker
        let ct = pke::encrypt(&ek, b"from sdk").unwrap();
        assert_eq!(
            vss_common::pke::pke_decrypt_bytes(&dk.to_bytes(), &ct.to_bytes()).unwrap(),
            b"from sdk"
        );
    }
}

#[test]
fn contract_id_encodings_agree() {
    use ace_sdk::aptos::common::ContractID;
    use ace_sdk::AccountAddress;

    let module_addr = AccountAddress([0x33; 32]);
    let worker_cid =
        network_node::verify::ContractId::Aptos(network_node::verify::AptosContractId {
            chain_id: 118,
            module_addr: module_addr.0,
            module_name: "acl".into(),
        });
    let sdk_cid = ContractID::new_aptos(118, module_addr, "acl");
    assert_eq!(bcs::to_bytes(&worker_cid).unwrap(), sdk_cid.to_bytes());
}

#[test]
fn signature_encodings_agree() {
    use ace_sdk::sig;
    let (pk, sk) = sig::keygen();
    let dalek = ed25519_dalek::SigningKey::from_bytes(&sk.bytes);
    // worker-signed -> SDK-verified, and both encodings identical
    let worker_sig = vss_common::sig::sign_ed25519(&dalek, b"msg");
    let sdk_sig = sig::Signature::from_bytes(&worker_sig.to_bytes()).unwrap();
    assert!(sig::verify(b"msg", &sdk_sig, &pk));
    assert_eq!(
        sk.sign(b"msg").to_bytes(),
        worker_sig.to_bytes(),
        "ed25519 is deterministic"
    );
    // SDK public key bytes parse and verify on the worker side
    let worker_pk = vss_common::sig::PublicKey::from_bytes(&pk.to_bytes()).unwrap();
    assert!(worker_pk.verify(b"msg", &worker_sig).unwrap());
    assert_eq!(worker_pk.to_bytes(), pk.to_bytes());
}
