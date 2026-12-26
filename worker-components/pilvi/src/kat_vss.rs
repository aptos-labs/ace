// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Known-answer vectors for the `pq_vss` dealer (SPEC.md §11.7):
//! `test-fixtures/pq-vss-dealing-kat-v1.json`.
//!
//! Every case records its own session address and is rebuilt from it, so the file stays valid
//! when regenerated for the session addresses a Move unit test produces:
//!   PQ_VSS_KAT_SESSIONS=<hex single>,<hex dual> \
//!     cargo test -p pilvi regenerate_vss_kat_fixture -- --ignored
//! (without the variable, the default addresses below are used).

use crate::kat::dec;
use crate::vss::{verify_plaintext, Dealing, Segment, VssParams};
use crate::*;
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};

const VSS_FIXTURE: &str = include_str!("../../../test-fixtures/pq-vss-dealing-kat-v1.json");
const VSS_FIXTURE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test-fixtures/pq-vss-dealing-kat-v1.json"
);

struct Case {
    name: &'static str,
    params: VssParams,
    seed_label: &'static [u8],
    reveal_position: usize,
}

const CASES: [Case; 2] = [
    Case {
        name: "single-4-2",
        params: VssParams::Single { n: 4, t: 2 },
        seed_label: b"ACE-PQVSS-v1 KAT dealing seed single-4-2",
        reveal_position: 3,
    },
    Case {
        name: "dual-4-2-to-7-3",
        params: VssParams::Dual {
            n: 4,
            t: 2,
            n_new: 7,
            t_new: 3,
        },
        seed_label: b"ACE-PQVSS-v1 KAT dealing seed dual-4-2-to-7-3",
        // New holder k = 2 (global position n + 2).
        reveal_position: 6,
    },
];

fn default_session(i: usize) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[30] = 0x5e;
    s[31] = 0x50 + i as u8;
    s
}

fn sha3(b: &[u8]) -> [u8; 32] {
    Sha3_256::digest(b).into()
}

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

fn args_hex(args: &[Vec<u8>]) -> Vec<String> {
    args.iter().map(|a| h(a)).collect()
}

fn element_hex(e: &[u64]) -> String {
    let mut b = Vec::with_capacity(8 * e.len());
    for l in e {
        b.extend_from_slice(&l.to_le_bytes());
    }
    h(&b)
}

fn u256_dec(d: &[u8; 32]) -> String {
    let mut l = [0u64; 5];
    for (i, w) in d.as_chunks::<8>().0.iter().enumerate() {
        l[i] = u64::from_le_bytes(*w);
    }
    dec(&l)
}

/// `pq_vss::deal_dummy_for_testing`'s digests: SHA3-256(BCS(u64 p)).
fn dummy_ct_digest(p: usize) -> [u8; 32] {
    sha3(&(p as u64).to_le_bytes())
}

fn build_case(c: &Case, session: &[u8; 32]) -> Value {
    let seed = sha3(c.seed_label);
    let d = Dealing::deal(&seed, session, c.params, None).unwrap();
    let p = d.params();
    let n_pos = p.num_positions();
    let positions: Vec<Value> = (0..n_pos)
        .map(|pos| {
            let pt = d.plaintext(pos).unwrap();
            let r = verify_plaintext(session, &p, d.commitments(), d.z_hash(), pos, &pt).unwrap();
            let seg = match r.segment {
                Segment::Single => "single",
                Segment::Old => "old",
                Segment::New => "new",
            };
            json!({
                "position": pos,
                "segment": seg,
                "index": r.share.index(),
                "salt_hex": h(&d.opening(pos).unwrap().salt),
                "plaintext_len": pt.len(),
                "plaintext_sha3": h(&sha3(&pt)),
                "share_wire_sha3": h(&sha3(&serialize_share(&r.share))),
                "xwing_eseed_hex": h(&d.xwing_eseed(pos).unwrap()[..]),
            })
        })
        .collect();
    let ct: Vec<[u8; 32]> = (0..n_pos).map(dummy_ct_digest).collect();
    let mut v = json!({
        "name": c.name,
        "mode": if matches!(p, VssParams::Single { .. }) { "single" } else { "dual" },
        "session_hex": h(session),
        "dealing_seed_hex": h(&seed),
        "commitments_hex": d.commitments().iter().map(|x| h(x)).collect::<Vec<_>>(),
        "challenge_seed_hex": h(d.challenge_seed()),
        "challenge_scalars_dec": d.challenge_scalars().iter().map(u256_dec).collect::<Vec<_>>(),
        "z_hash_hex": h(d.z_hash()),
        "z_elements_hex": d.z().iter().map(|e| element_hex(e)).collect::<Vec<_>>(),
        "z_upload_calls": d.z_upload_calls().iter().map(|u| json!({
            "element_start": u.element_start,
            "bcs_args_hex": args_hex(&u.bcs_args()),
        })).collect::<Vec<_>>(),
        "dummy_ct_digests_hex": ct.iter().map(|x| h(x)).collect::<Vec<_>>(),
        "commit_bcs_args_hex": args_hex(&d.commit_args(&ct).unwrap()),
        "positions": positions,
        "reveal": {
            "position": c.reveal_position,
            "calls": d.reveal_calls(c.reveal_position).unwrap().iter().map(|r| json!({
                "element_start": r.element_start,
                "bcs_args_hex": args_hex(&r.bcs_args()),
            })).collect::<Vec<_>>(),
        },
    });
    let o = v.as_object_mut().unwrap();
    match p {
        VssParams::Single { n, t } => {
            o.insert("n".into(), json!(n));
            o.insert("t".into(), json!(t));
        }
        VssParams::Dual { n, t, n_new, t_new } => {
            o.insert("n".into(), json!(n));
            o.insert("t".into(), json!(t));
            o.insert("n_new".into(), json!(n_new));
            o.insert("t_new".into(), json!(t_new));
        }
    }
    v
}

fn build(sessions: &[[u8; 32]]) -> Value {
    json!({
        "version": "ACE-PQVSS-v1",
        "description": "Known-answer vectors for the pq_vss Pi_LA dealer (worker-components/pilvi \
            SPEC.md §11). Elements are pq_rq coefficient-domain R_q elements; *_elements_hex are \
            the 1280 u64 limbs as 10240 little-endian bytes. bcs_args_hex are the BCS-encoded \
            entry-function arguments after the signer: on_dealer_commit(session_addr, \
            commitments, ct_digests, z_hash), on_dealer_upload_z(session_addr, element_start, \
            elements), on_dealer_reveal(session_addr, recipient_idx, element_start, salt, \
            elements). ct digests are dummies, SHA3-256(BCS(u64 p)) as in \
            pq_vss::deal_dummy_for_testing. dealing_seed = SHA3-256(label); the dealing is \
            deterministic from (dealing seed, session) per SPEC.md §11.3. sha3 = SHA3-256 hex.",
        "domains": {
            "commit": "ACE-PQVSS-v1/commit",
            "challenge": "ACE-PQVSS-v1/challenge",
            "dual_challenge": "ACE-PQVSS-v1/dual-challenge",
            "z_hash": "ACE-PQVSS-v1/z-hash",
        },
        "cases": CASES.iter().zip(sessions).map(|(c, s)| build_case(c, s)).collect::<Vec<_>>(),
    })
}

fn parse_session(s: &str) -> [u8; 32] {
    let s = s.trim().trim_start_matches("0x");
    let padded = format!("{s:0>64}");
    hex::decode(padded)
        .expect("session must be hex")
        .try_into()
        .expect("session must be at most 32 bytes")
}

#[test]
fn vss_kat_fixture_matches() {
    let expected: Value = serde_json::from_str(VSS_FIXTURE).expect("fixture parses");
    let sessions: Vec<[u8; 32]> = expected["cases"]
        .as_array()
        .expect("fixture has cases")
        .iter()
        .map(|c| parse_session(c["session_hex"].as_str().unwrap()))
        .collect();
    assert_eq!(sessions.len(), CASES.len());
    assert!(
        build(&sessions) == expected,
        "pq_vss KAT mismatch: a frozen convention changed (see SPEC.md §11)."
    );
}

#[test]
#[ignore]
fn regenerate_vss_kat_fixture() {
    let sessions: Vec<[u8; 32]> = match std::env::var("PQ_VSS_KAT_SESSIONS") {
        Ok(v) => v.split(',').map(parse_session).collect(),
        Err(_) => (0..CASES.len()).map(default_session).collect(),
    };
    assert_eq!(sessions.len(), CASES.len(), "one session per case");
    let s = serde_json::to_string_pretty(&build(&sessions)).unwrap() + "\n";
    std::fs::write(VSS_FIXTURE_PATH, s).unwrap();
}
