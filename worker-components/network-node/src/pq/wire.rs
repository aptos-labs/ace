// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Point-to-point PQ messages (off chain). Both are BCS-encoded and POSTed as
//! `application/octet-stream` to `{endpoint}/pq/v1/{dealing,opening}`.
//!
//! **Dealing** (`pq_vss` dealer → share holder). Authenticated by the chain: the recipient
//! accepts it only if `SHA3-256(ct) == ct_digests[position]`, which the dealer posted in its
//! signed `on_dealer_commit` transaction. `ct` is BCS(`pke::Ciphertext::XWing`) under the
//! recipient's pinned per-epoch share key with AD [`super::keys::dealing_ad`], encrypted with the
//! dealing's derandomized `eseed`. The plaintext is the VSS backend's point-to-point plaintext
//! (opening and z, opaque here); the backend checks z against the on-chain `z_hash`.
//!
//! **Masked opening** (DKR old holder `i` → new holder `k`, protocols.md §9.4 step 3). Not on
//! chain, so it is **signed** with the sender's account key over
//!
//! ```text
//! "ACE-PQ-DKR-OPENING-v1" ‖ dkr_session (32) ‖ u64 sender_pos ‖ recipient (32) ‖ SHA3-256(ct)
//! ```
//!
//! and the receiver checks the signature against the sender's on-chain authentication key and
//! that `current_nodes[sender_pos] == sender`. Without this an outsider could inject more than
//! `f` openings and defeat RS decoding. `ct` is BCS(`pke::Ciphertext::XWing`) of the pilvi
//! masked-opening wire object (kind `0x03`, header index `sender_pos`) under the recipient's
//! share key for `recipient_key_epoch`, with AD [`opening_ad`] (defense in depth).

use super::types::Addr;
use anyhow::{anyhow, Result};
use ed25519_dalek::{Signer, Verifier};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

/// Current version of both message formats.
pub const WIRE_VERSION: u8 = 1;
/// Signature domain of a masked opening.
pub const OPENING_SIG_DST: &[u8] = b"ACE-PQ-DKR-OPENING-v1";
/// X-Wing associated-data prefix of a masked opening.
pub const OPENING_AD_DST: &[u8] = b"ACE-PQ-DKR-OPENING-v1/ct";

/// Message kind; also the URL path segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MsgKind {
    Dealing,
    Opening,
}

impl MsgKind {
    pub fn path(&self) -> &'static str {
        match self {
            MsgKind::Dealing => "/pq/v1/dealing",
            MsgKind::Opening => "/pq/v1/opening",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DealingMsg {
    pub version: u8,
    pub vss_session: Addr,
    /// Global position in the session (dual: old segment first).
    pub position: u64,
    /// BCS(`pke::Ciphertext`); its SHA3-256 must equal the on-chain `ct_digests[position]`.
    /// The plaintext carries the opening and z (pilvi SPEC.md §11.5).
    pub ct: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpeningMsg {
    pub version: u8,
    pub dkr_session: Addr,
    pub sender: Addr,
    /// Old committee index i (= `current_nodes` index).
    pub sender_pos: u64,
    pub recipient: Addr,
    /// New committee index k (= `new_nodes` index).
    pub recipient_pos: u64,
    /// `pq_share_key` label of the recipient key `ct` is encrypted to.
    pub recipient_key_epoch: u64,
    /// BCS(`pke::Ciphertext`) of the pilvi masked opening (kind 0x03).
    pub ct: Vec<u8>,
    /// Sender's Ed25519 public key (32 bytes).
    pub sender_pk: Vec<u8>,
    /// Ed25519 signature over [`opening_signing_message`] (64 bytes).
    pub sig: Vec<u8>,
}

pub fn sha3(bytes: &[u8]) -> [u8; 32] {
    Sha3_256::digest(bytes).into()
}

/// The bytes a masked-opening sender signs.
pub fn opening_signing_message(dkr_session: &Addr, sender_pos: u64, recipient: &Addr, ct: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(OPENING_SIG_DST.len() + 32 + 8 + 32 + 32);
    m.extend_from_slice(OPENING_SIG_DST);
    m.extend_from_slice(dkr_session);
    m.extend_from_slice(&sender_pos.to_le_bytes());
    m.extend_from_slice(recipient);
    m.extend_from_slice(&sha3(ct));
    m
}

/// X-Wing associated data of a masked opening.
pub fn opening_ad(dkr_session: &Addr, sender_pos: u64, recipient_pos: u64) -> Vec<u8> {
    let mut ad = OPENING_AD_DST.to_vec();
    ad.extend_from_slice(dkr_session);
    ad.extend_from_slice(&sender_pos.to_le_bytes());
    ad.extend_from_slice(&recipient_pos.to_le_bytes());
    ad
}

/// Aptos single-key Ed25519 authentication key: SHA3-256(pk ‖ 0x00).
pub fn ed25519_auth_key(pk: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(pk);
    h.update([0u8]);
    h.finalize().into()
}

impl OpeningMsg {
    /// Build and sign.
    #[allow(clippy::too_many_arguments)]
    pub fn signed(
        sk: &ed25519_dalek::SigningKey,
        dkr_session: Addr,
        sender: Addr,
        sender_pos: u64,
        recipient: Addr,
        recipient_pos: u64,
        recipient_key_epoch: u64,
        ct: Vec<u8>,
    ) -> Self {
        let sig = sk.sign(&opening_signing_message(&dkr_session, sender_pos, &recipient, &ct));
        OpeningMsg {
            version: WIRE_VERSION,
            dkr_session,
            sender,
            sender_pos,
            recipient,
            recipient_pos,
            recipient_key_epoch,
            ct,
            sender_pk: sk.verifying_key().to_bytes().to_vec(),
            sig: sig.to_bytes().to_vec(),
        }
    }

    /// Check the signature and that `sender_pk` is the key behind `expected_auth_key` (the
    /// sender's on-chain authentication key). Does not check the sender's committee position.
    pub fn verify_signature(&self, expected_auth_key: &[u8; 32]) -> Result<()> {
        let pk: [u8; 32] = self
            .sender_pk
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("sender_pk must be 32 bytes"))?;
        if ed25519_auth_key(&pk) != *expected_auth_key {
            return Err(anyhow!("sender_pk does not match the sender's on-chain authentication key"));
        }
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk)
            .map_err(|_| anyhow!("invalid sender_pk"))?;
        let sig_bytes: [u8; 64] = self
            .sig
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("signature must be 64 bytes"))?;
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        vk.verify(
            &opening_signing_message(&self.dkr_session, self.sender_pos, &self.recipient, &self.ct),
            &sig,
        )
        .map_err(|_| anyhow!("bad masked-opening signature"))
    }
}

pub fn encode<T: Serialize>(m: &T) -> Vec<u8> {
    bcs::to_bytes(m).expect("BCS encoding of a wire struct cannot fail")
}

/// Decode with a version check. Rejects trailing bytes (BCS is strict).
pub fn decode_dealing(b: &[u8]) -> Result<DealingMsg> {
    let m: DealingMsg = bcs::from_bytes(b).map_err(|e| anyhow!("dealing BCS decode: {e}"))?;
    if m.version != WIRE_VERSION {
        return Err(anyhow!("unsupported dealing version {}", m.version));
    }
    Ok(m)
}

pub fn decode_opening(b: &[u8]) -> Result<OpeningMsg> {
    let m: OpeningMsg = bcs::from_bytes(b).map_err(|e| anyhow!("opening BCS decode: {e}"))?;
    if m.version != WIRE_VERSION {
        return Err(anyhow!("unsupported opening version {}", m.version));
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sk(b: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[b; 32])
    }

    #[test]
    fn auth_key_matches_vss_common_address_derivation() {
        let k = sk(3);
        assert_eq!(
            ed25519_auth_key(&k.verifying_key().to_bytes()),
            vss_common::compute_account_address(&k.verifying_key())
        );
    }

    #[test]
    fn signed_opening_round_trip_and_tamper() {
        let k = sk(1);
        let auth = ed25519_auth_key(&k.verifying_key().to_bytes());
        let m = OpeningMsg::signed(&k, [9; 32], [1; 32], 2, [5; 32], 3, 7, vec![1, 2, 3]);
        let m2 = decode_opening(&encode(&m)).unwrap();
        assert_eq!(m, m2);
        m2.verify_signature(&auth).unwrap();

        // Wrong on-chain key (impersonation with the attacker's own key).
        let other = ed25519_auth_key(&sk(2).verifying_key().to_bytes());
        assert!(m2.verify_signature(&other).is_err());

        // Any change to a signed field breaks the signature.
        let mut t = m2.clone();
        t.sender_pos = 1;
        assert!(t.verify_signature(&auth).is_err());
        let mut t = m2.clone();
        t.recipient = [6; 32];
        assert!(t.verify_signature(&auth).is_err());
        let mut t = m2.clone();
        t.dkr_session = [8; 32];
        assert!(t.verify_signature(&auth).is_err());
        let mut t = m2.clone();
        t.ct.push(0);
        assert!(t.verify_signature(&auth).is_err());
        // Unsigned.
        let mut t = m2.clone();
        t.sig = vec![];
        assert!(t.verify_signature(&auth).is_err());
        let mut t = m2;
        t.sig = vec![0; 64];
        assert!(t.verify_signature(&auth).is_err());
    }

    #[test]
    fn dealing_round_trip_and_version() {
        let m = DealingMsg { version: WIRE_VERSION, vss_session: [1; 32], position: 4, ct: vec![7; 10] };
        assert_eq!(decode_dealing(&encode(&m)).unwrap(), m);
        let mut bad = m.clone();
        bad.version = 9;
        assert!(decode_dealing(&encode(&bad)).is_err());
        let mut trailing = encode(&m);
        trailing.push(0);
        assert!(decode_dealing(&trailing).is_err());
    }
}
