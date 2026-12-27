// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Point-to-point PQ messages (off chain, protocols.md §6.6). **Recipients
//! pull**: the dealer (or DKR old holder) serves, the party that is missing something asks and
//! retries. Nodes accept no unsolicited large uploads.
//!
//! **Request** ([`SignedPullRequest`], BCS, `POST {responder endpoint}`[`PULL_PATH`], ≤
//! [`MAX_REQUEST_BYTES`]). Signed with the requester's account key over
//!
//! ```text
//! "ACE-PQ-PULL-v1" ‖ session (32) ‖ u64 requester_pos ‖ SHA3-256(BCS(PullRequest))
//! ```
//!
//! The responder checks the signature against the requester's on-chain authentication key, that
//! the request names it as `responder`, and that the requester holds `requester_pos` in the
//! session. Responses are useless to anyone else (encrypted, and checked against on-chain
//! digests or signed), so the signature only limits who can make a node spend bandwidth.
//!
//! **Dealing** (response to a [`MsgKind::Dealing`] pull; `pq_vss` dealer → share holder).
//! Authenticated by the chain: the recipient accepts it only if `SHA3-256(ct) ==
//! ct_digests[position]`, which the dealer posted in its signed `on_dealer_commit` transaction.
//! `ct` is BCS(`pke::Ciphertext::XWing`) under the per-epoch share key the session lists for the recipient with AD
//! [`super::keys::dealing_ad`], encrypted with the dealing's derandomized `eseed`, so a restarted
//! dealer regenerates byte-identical ciphertexts. The plaintext is the VSS backend's
//! point-to-point plaintext (the opening and z, opaque here; pilvi SPEC.md §11.5): z travels
//! inside `ct`, so serving `ct_{j,k}` only to `k` also serves z only to recipients. The backend
//! checks z against the on-chain `z_hash`.
//!
//! **Aggregate share** (response to a [`MsgKind::Aggregate`] pull; `pq_recon` holder `i` → another
//! holder, protocols.md §6.4 step 2). Not on chain, so it is **signed** with the sender's account
//! key over
//!
//! ```text
//! "ACE-PQ-RECON-AGGREGATE-v1" ‖ recon_session (32) ‖ u64 sender_pos ‖ SHA3-256(share)
//! ```
//!
//! and the receiver checks the signature against the sender's on-chain authentication key and
//! that `holders[sender_pos] == sender`. Without this an outsider could inject more than `f`
//! aggregate shares and defeat error correction. `share` is the pilvi masked-opening wire object
//! (kind `0x03`, header index `sender_pos`). It is not encrypted: once the reconstructed value is
//! public, so is everything these shares determine beyond it.
//!
//! **Result** (response to a [`MsgKind::Result`] pull): the reconstructed value itself, which is
//! public. The asker checks its hash against the on-chain `pq_recon` result.

use super::types::Addr;
use anyhow::{anyhow, Result};
use ed25519_dalek::{Signer, Verifier};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

/// Current version of every message format here.
pub const WIRE_VERSION: u8 = 1;
/// Signature domain of an aggregate share.
pub const AGGREGATE_SIG_DST: &[u8] = b"ACE-PQ-RECON-AGGREGATE-v1";
/// Signature domain of a pull request.
pub const PULL_SIG_DST: &[u8] = b"ACE-PQ-PULL-v1";
/// The one PQ route: `POST` a [`SignedPullRequest`], get the item (BCS) back.
pub const PULL_PATH: &str = "/pq/v1/fetch";
/// Largest accepted request body (a signed request is ≈ 210 bytes).
pub const MAX_REQUEST_BYTES: usize = 1024;
/// Largest accepted response body. A dealing is ≈ 0.56 MB of opening plus z (≈ 70–133 KB at
/// t = 7), at most ≈ 0.7 MB of ciphertext; a masked opening ≈ 0.55 MB.
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// What a pull asks for (`PullRequest::kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MsgKind {
    /// `ct_{j,k}` (with z inside) of one VSS position, from its dealer. `session` is the
    /// `pq_vss` session, `requester_pos` the requester's global position in it.
    Dealing,
    /// The aggregate share of the responder (a holder of the `pq_recon` session `session`).
    Aggregate,
    /// The reconstructed value of the `pq_recon` session `session`.
    Result,
}

impl MsgKind {
    pub fn code(self) -> u8 {
        match self {
            MsgKind::Dealing => 0,
            MsgKind::Aggregate => 1,
            MsgKind::Result => 2,
        }
    }

    pub fn from_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(MsgKind::Dealing),
            1 => Some(MsgKind::Aggregate),
            2 => Some(MsgKind::Result),
            _ => None,
        }
    }
}

/// The signed part of a pull.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequest {
    pub version: u8,
    /// [`MsgKind::code`].
    pub kind: u8,
    /// Dealing: the `pq_vss` session; aggregate and result: the `pq_recon` session.
    pub session: Addr,
    pub requester: Addr,
    /// Dealing: the requester's global position in the VSS session (dual: old segment first);
    /// aggregate: its index among the holders; result: not checked.
    pub requester_pos: u64,
    /// The node asked (the dealer, or a holder). Another node rejects the request.
    pub responder: Addr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPullRequest {
    pub request: PullRequest,
    /// Requester's Ed25519 public key (32 bytes).
    pub requester_pk: Vec<u8>,
    /// Ed25519 signature over [`pull_signing_message`] (64 bytes).
    pub sig: Vec<u8>,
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
pub struct AggregateMsg {
    pub version: u8,
    pub recon_session: Addr,
    pub sender: Addr,
    /// Index among the session's holders.
    pub sender_pos: u64,
    /// The pilvi masked-opening wire object (kind 0x03).
    pub share: Vec<u8>,
    /// Sender's Ed25519 public key (32 bytes).
    pub sender_pk: Vec<u8>,
    /// Ed25519 signature over [`aggregate_signing_message`] (64 bytes).
    pub sig: Vec<u8>,
}

pub fn sha3(bytes: &[u8]) -> [u8; 32] {
    Sha3_256::digest(bytes).into()
}

/// The bytes an aggregate-share sender signs.
pub fn aggregate_signing_message(recon_session: &Addr, sender_pos: u64, share: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(AGGREGATE_SIG_DST.len() + 32 + 8 + 32);
    m.extend_from_slice(AGGREGATE_SIG_DST);
    m.extend_from_slice(recon_session);
    m.extend_from_slice(&sender_pos.to_le_bytes());
    m.extend_from_slice(&sha3(share));
    m
}

/// The bytes a pull requester signs.
pub fn pull_signing_message(r: &PullRequest) -> Vec<u8> {
    let mut m = Vec::with_capacity(PULL_SIG_DST.len() + 32 + 8 + 32);
    m.extend_from_slice(PULL_SIG_DST);
    m.extend_from_slice(&r.session);
    m.extend_from_slice(&r.requester_pos.to_le_bytes());
    m.extend_from_slice(&sha3(&encode(r)));
    m
}

/// Check an Ed25519 signature by `pk` over `msg`, and that `pk` is the key behind
/// `expected_auth_key` (the signer's on-chain authentication key).
fn verify_ed25519(pk: &[u8], sig: &[u8], msg: &[u8], expected_auth_key: &[u8; 32], what: &str) -> Result<()> {
    let pk: [u8; 32] = pk.try_into().map_err(|_| anyhow!("{what}: public key must be 32 bytes"))?;
    if ed25519_auth_key(&pk) != *expected_auth_key {
        return Err(anyhow!("{what}: public key does not match the signer's on-chain authentication key"));
    }
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|_| anyhow!("{what}: invalid public key"))?;
    let sig: [u8; 64] = sig.try_into().map_err(|_| anyhow!("{what}: signature must be 64 bytes"))?;
    vk.verify(msg, &ed25519_dalek::Signature::from_bytes(&sig))
        .map_err(|_| anyhow!("{what}: bad signature"))
}

impl SignedPullRequest {
    /// Build and sign `PullRequest { version: WIRE_VERSION, .. }`.
    pub fn signed(
        sk: &ed25519_dalek::SigningKey,
        kind: MsgKind,
        session: Addr,
        requester: Addr,
        requester_pos: u64,
        responder: Addr,
    ) -> Self {
        let request = PullRequest { version: WIRE_VERSION, kind: kind.code(), session, requester, requester_pos, responder };
        let sig = sk.sign(&pull_signing_message(&request));
        SignedPullRequest { request, requester_pk: sk.verifying_key().to_bytes().to_vec(), sig: sig.to_bytes().to_vec() }
    }

    /// Check the signature against the requester's on-chain authentication key. Does not check
    /// the requester's position in the session.
    pub fn verify_signature(&self, expected_auth_key: &[u8; 32]) -> Result<()> {
        verify_ed25519(&self.requester_pk, &self.sig, &pull_signing_message(&self.request), expected_auth_key, "pull request")
    }
}

/// Aptos single-key Ed25519 authentication key: SHA3-256(pk ‖ 0x00).
pub fn ed25519_auth_key(pk: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(pk);
    h.update([0u8]);
    h.finalize().into()
}

impl AggregateMsg {
    /// Build and sign.
    pub fn signed(sk: &ed25519_dalek::SigningKey, recon_session: Addr, sender: Addr, sender_pos: u64, share: Vec<u8>) -> Self {
        let sig = sk.sign(&aggregate_signing_message(&recon_session, sender_pos, &share));
        AggregateMsg {
            version: WIRE_VERSION,
            recon_session,
            sender,
            sender_pos,
            share,
            sender_pk: sk.verifying_key().to_bytes().to_vec(),
            sig: sig.to_bytes().to_vec(),
        }
    }

    /// Check the signature and that `sender_pk` is the key behind `expected_auth_key` (the
    /// sender's on-chain authentication key). Does not check the sender's position.
    pub fn verify_signature(&self, expected_auth_key: &[u8; 32]) -> Result<()> {
        let msg = aggregate_signing_message(&self.recon_session, self.sender_pos, &self.share);
        verify_ed25519(&self.sender_pk, &self.sig, &msg, expected_auth_key, "aggregate share")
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

/// Decode a pull request: version and kind checked, strict BCS, at most [`MAX_REQUEST_BYTES`].
pub fn decode_pull_request(b: &[u8]) -> Result<(MsgKind, SignedPullRequest)> {
    if b.len() > MAX_REQUEST_BYTES {
        return Err(anyhow!("pull request larger than {MAX_REQUEST_BYTES} bytes"));
    }
    let m: SignedPullRequest = bcs::from_bytes(b).map_err(|e| anyhow!("pull request BCS decode: {e}"))?;
    if m.request.version != WIRE_VERSION {
        return Err(anyhow!("unsupported pull request version {}", m.request.version));
    }
    let kind = MsgKind::from_code(m.request.kind).ok_or_else(|| anyhow!("unknown pull kind {}", m.request.kind))?;
    Ok((kind, m))
}

pub fn decode_aggregate(b: &[u8]) -> Result<AggregateMsg> {
    let m: AggregateMsg = bcs::from_bytes(b).map_err(|e| anyhow!("aggregate share BCS decode: {e}"))?;
    if m.version != WIRE_VERSION {
        return Err(anyhow!("unsupported aggregate share version {}", m.version));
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
    fn signed_aggregate_round_trip_and_tamper() {
        let k = sk(1);
        let auth = ed25519_auth_key(&k.verifying_key().to_bytes());
        let m = AggregateMsg::signed(&k, [9; 32], [1; 32], 2, vec![1, 2, 3]);
        let m2 = decode_aggregate(&encode(&m)).unwrap();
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
        t.recon_session = [8; 32];
        assert!(t.verify_signature(&auth).is_err());
        let mut t = m2.clone();
        t.share.push(0);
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
    fn signed_pull_request_round_trip_and_tamper() {
        let k = sk(4);
        let auth = ed25519_auth_key(&k.verifying_key().to_bytes());
        let m = SignedPullRequest::signed(&k, MsgKind::Aggregate, [9; 32], [4; 32], 3, [1; 32]);
        let (kind, m2) = decode_pull_request(&encode(&m)).unwrap();
        assert_eq!((kind, &m2), (MsgKind::Aggregate, &m));
        m2.verify_signature(&auth).unwrap();
        assert!(encode(&m).len() < MAX_REQUEST_BYTES);

        let other = ed25519_auth_key(&sk(5).verifying_key().to_bytes());
        assert!(m2.verify_signature(&other).is_err(), "someone else's key");
        let tampered: Vec<SignedPullRequest> = vec![
            { let mut t = m2.clone(); t.request.requester_pos = 4; t },
            { let mut t = m2.clone(); t.request.session = [8; 32]; t },
            { let mut t = m2.clone(); t.request.responder = [2; 32]; t },
            { let mut t = m2.clone(); t.request.kind = MsgKind::Dealing.code(); t },
            { let mut t = m2.clone(); t.sig = vec![]; t },
            { let mut t = m2.clone(); t.sig = vec![0; 64]; t },
        ];
        for t in tampered {
            assert!(t.verify_signature(&auth).is_err(), "{t:?}");
        }
        let mut bad = m.clone();
        bad.request.kind = 7;
        assert!(decode_pull_request(&encode(&bad)).is_err());
        let mut bad = m.clone();
        bad.request.version = 2;
        assert!(decode_pull_request(&encode(&bad)).is_err());
        let mut trailing = encode(&m);
        trailing.push(0);
        assert!(decode_pull_request(&trailing).is_err());
        assert!(decode_pull_request(&vec![0u8; MAX_REQUEST_BYTES + 1]).is_err());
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
