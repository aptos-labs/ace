// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Known-answer vectors for cross-implementation interoperability (SPEC.md §7).
//!
//! The fixture lives in `test-fixtures/pilvi-dprf-kat-v1.json`. Regenerate (only when a
//! convention is deliberately changed, which also requires a new version string):
//!   cargo test -p pilvi regenerate_kat_fixture -- --ignored

use crate::field::{Fq, Limbs, HALF_Q, LIMBS, PSI, Q};
use crate::prf::{round_p_to_bit, xi_lambda};
use crate::ring::{ctx, PHI};
use crate::*;
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};

const FIXTURE: &str = include_str!("../../../test-fixtures/pilvi-dprf-kat-v1.json");
const FIXTURE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test-fixtures/pilvi-dprf-kat-v1.json"
);

fn be_hex(l: &Limbs) -> String {
    let mut s = String::new();
    for x in l.iter().rev() {
        s.push_str(&format!("{x:016x}"));
    }
    let t = s.trim_start_matches('0');
    if t.is_empty() {
        "0".into()
    } else {
        t.into()
    }
}

pub(crate) fn dec(l: &Limbs) -> String {
    let mut x = *l;
    let mut digits = Vec::new();
    while x != [0; LIMBS] {
        let mut rem = 0u128;
        for limb in x.iter_mut().rev() {
            let cur = (rem << 64) | *limb as u128;
            *limb = (cur / 10) as u64;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
    }
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

fn u128_hex(v: u128) -> String {
    format!("{v:x}")
}

fn sha3(b: &[u8]) -> String {
    hex::encode(Sha3_256::digest(b))
}

/// floor(m·q / 2^s) for small m (exact, 6-limb product).
fn mul_shift(m: u64, s: u32) -> Limbs {
    let mut p = [0u64; LIMBS + 1];
    let mut c = 0u128;
    for i in 0..LIMBS {
        let t = (Q[i] as u128) * (m as u128) + c;
        p[i] = t as u64;
        c = t >> 64;
    }
    p[LIMBS] = c as u64;
    let ws = (s / 64) as usize;
    let bs = s % 64;
    let mut r = [0u64; LIMBS];
    for (i, ri) in r.iter_mut().enumerate() {
        let lo = p.get(i + ws).copied().unwrap_or(0);
        let hi = p.get(i + ws + 1).copied().unwrap_or(0);
        *ri = if bs == 0 {
            lo
        } else {
            (lo >> bs) | (hi << (64 - bs))
        };
    }
    r
}

fn add_small(a: &Limbs, v: u64) -> Limbs {
    let mut r = *a;
    let mut c = v as u128;
    for x in r.iter_mut() {
        let t = *x as u128 + c;
        *x = t as u64;
        c = t >> 64;
    }
    r
}

fn hash_input_case(x: &[u8]) -> Value {
    let y = hash_input(x);
    let mut all = Vec::with_capacity(RANK * PHI * 40);
    for k in 0..RANK {
        for j in 0..PHI {
            all.extend_from_slice(&y.element_le_bytes(k, j));
        }
    }
    let first: Vec<String> = (0..4).map(|j| be_hex(&y.0[0][j].0)).collect();
    json!({
        "x_hex": hex::encode(x),
        "y_0_first4_slots_hex": first,
        "y_1_slot0_hex": be_hex(&y.0[1][0].0),
        "y_53_slot255_hex": be_hex(&y.0[RANK - 1][PHI - 1].0),
        "y_all_le40_sha3_256": sha3(&all),
    })
}

fn rounding_cases() -> Value {
    let c = ctx();
    let one = [1u64, 0, 0, 0, 0];
    let qm1 = crate::field::sub_limbs(&Q, &one).0;
    let mut a_vals: Vec<Limbs> = vec![[0; 5], one, HALF_Q, add_small(&HALF_Q, 1), qm1];
    // Boundaries between output m and m+1: a = floor((2m+1)q / 2^96) and a + 1.
    for m in [0u64, 1, 12345, (1u64 << 63) - 1] {
        let a = mul_shift(2 * m + 1, 96);
        a_vals.push(a);
        a_vals.push(add_small(&a, 1));
    }
    // Pseudo-random values from the sampler.
    let mut s = crate::hash::UniformSampler::new(b"ACE-PQPRF-v1/KAT-ROUND", b"");
    for _ in 0..8 {
        a_vals.push(s.next());
    }
    let q_to_p: Vec<Value> = a_vals
        .iter()
        .map(|a| json!({"a_hex": be_hex(a), "round_p_hex": u128_hex(c.round_q_to_pow2(a, LOG_P))}))
        .collect();
    // Direct PRF rounding: ⌊8a mod q⌉_2.
    let q_to_u: Vec<Value> = a_vals
        .iter()
        .map(|a| {
            let mut z = Fq(*a);
            for _ in 0..3 {
                z = z.double();
            }
            json!({"a_hex": be_hex(a), "round_u_of_8a": c.round_q_to_pow2(&z.0, 1) as u64})
        })
        .collect();
    let p93 = 1u128 << 93;
    let vs = [
        0,
        1,
        p93 - 1,
        p93,
        p93 + 1,
        2 * p93,
        3 * p93 - 1,
        3 * p93,
        (1u128 << 95) - 1,
        0x1234_5678_9abc_def0_1234_5678,
    ];
    let p_to_u: Vec<Value> = vs
        .iter()
        .map(|&v| json!({"v_hex": u128_hex(v), "round_u": round_p_to_bit(v) as u64}))
        .collect();
    json!({"q_to_p": q_to_p, "q_to_u_direct": q_to_u, "p_to_u": p_to_u})
}

fn xi_lambda_cases() -> Value {
    let sets: [&[u8]; 6] = [
        &[0],
        &[0, 1],
        &[0, 1, 2, 3],
        &[3, 7, 11, 19],
        &[0, 16, 8, 24, 4, 12, 20],
        &[0, 2, 5, 9, 13, 17, 19],
    ];
    let mut out = Vec::new();
    for set in sets {
        for &i in set {
            let l = xi_lambda(i, set);
            out.push(json!({"set": set, "i": i, "coeffs_x16m_mod_p_hex": l.iter().map(|&v| u128_hex(v)).collect::<Vec<_>>()}));
        }
    }
    Value::Array(out)
}

fn end_to_end_case(seed: &[u8], n: usize, x: &[u8]) -> Value {
    let th = Threshold::for_committee(n).unwrap();
    let (key, shares) = deal_from_seed(seed, n, th.t).unwrap();
    let y = hash_input(x);
    let direct = prf_direct(&key, &y);
    let parts: Vec<(u8, Partial)> = shares
        .iter()
        .map(|s| (s.index(), par_eval(s, &y)))
        .collect();
    let value = robust_decode(&parts, n, th.t, th.f).unwrap();
    assert_eq!(value, direct);
    let mut subsets = Vec::new();
    for sub in [(0..th.t).collect::<Vec<usize>>(), (n - th.t..n).collect()] {
        let sel: Vec<(u8, &Partial)> = sub.iter().map(|&j| (parts[j].0, &parts[j].1)).collect();
        subsets.push(json!({"set": sub, "prf_value_hex": hex::encode(reconstruct(&sel).unwrap().as_bytes())}));
    }
    json!({
        "seed_hex": hex::encode(seed),
        "n": n, "t": th.t, "f": th.f,
        "x_hex": hex::encode(x),
        "share_sha3_256": shares.iter().map(|s| sha3(&serialize_share(s))).collect::<Vec<_>>(),
        "share0_first_bytes_hex": hex::encode(&serialize_share(&shares[0])[..64]),
        "partials_hex": parts.iter().map(|(i, p)| hex::encode(serialize_partial(*i, p))).collect::<Vec<_>>(),
        "subset_reconstructions": subsets,
        "prf_value_hex": hex::encode(value.as_bytes()),
        "output_hex": hex::encode(derive_output(&value, x)),
    })
}

fn junk_partial(tag: u8) -> Vec<u8> {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    let mut h = sha3::Shake256::default();
    h.update(b"ACE-PQPRF-v1/KAT-JUNK");
    h.update(&[tag]);
    let mut body = [0u8; PARTIAL_BODY_LEN];
    h.finalize_xof().read(&mut body);
    body.to_vec()
}

/// Robust-decoding vectors: responses in arrival order, some replaced by junk.
fn robust_cases() -> Value {
    let mut out = Vec::new();
    for (seed, n, x) in [
        (
            &b"kat-seed-n4"[..],
            4usize,
            &b"ACE-PQPRF-v1 KAT input #1"[..],
        ),
        (b"kat-seed-n10", 10, b"ACE-PQPRF-v1 KAT input #2"),
    ] {
        let th = Threshold::for_committee(n).unwrap();
        let (_, shares) = deal_from_seed(seed, n, th.t).unwrap();
        let y = hash_input(x);
        let wire: Vec<Vec<u8>> = shares
            .iter()
            .map(|s| serialize_partial(s.index(), &par_eval(s, &y)))
            .collect();
        let with_junk = |junk: &[usize], take: usize| -> Vec<Vec<u8>> {
            wire.iter()
                .enumerate()
                .take(take)
                .map(|(j, w)| {
                    if junk.contains(&j) {
                        let mut b = w[..HEADER_LEN].to_vec();
                        b.extend(junk_partial(j as u8));
                        b
                    } else {
                        w.clone()
                    }
                })
                .collect()
        };
        // (a) f junk partials first, all n responses: decodes to the true value.
        // (b) f+1 junk among the first t+f responses only: no consistent set.
        let cases = [
            (
                with_junk(&(0..th.f).collect::<Vec<_>>(), n),
                "f junk first, all n responses",
            ),
            (
                with_junk(&(0..=th.f).collect::<Vec<_>>(), th.t + th.f),
                "f+1 junk among t+f responses",
            ),
        ];
        for (resp, label) in cases {
            let parsed: Vec<(u8, Partial)> = resp
                .iter()
                .map(|b| deserialize_partial(b).unwrap())
                .collect();
            let expected = match robust_decode(&parsed, n, th.t, th.f) {
                Ok(v) => json!({"prf_value_hex": hex::encode(v.as_bytes())}),
                Err(Error::NoConsistentSet) => json!({"error": "NoConsistentSet"}),
                Err(e) => panic!("{e}"),
            };
            out.push(json!({
                "label": label, "n": n, "t": th.t, "f": th.f,
                "responses_hex": resp.iter().map(hex::encode).collect::<Vec<_>>(),
                "expected": expected,
            }));
        }
    }
    Value::Array(out)
}

fn build() -> Value {
    json!({
        "description": "Known-answer vectors for the ACE-PQPRF-v1 Pilvi dPRF. See worker-components/pilvi/SPEC.md. Integers are big-endian hex without 0x unless the key says le.",
        "version": "ACE-PQPRF-v1",
        "params": {
            "q_dec": dec(&Q),
            "q_hex": be_hex(&Q),
            "psi_hex": be_hex(&PSI),
            "psi_generator": 3,
            "phi": PHI, "rank": RANK, "log_p": LOG_P, "u": U, "xi": XI, "K": K,
            "max_n": MAX_N, "max_t": MAX_T,
            "h_dst": String::from_utf8(H_DST.to_vec()).unwrap(),
            "kdf_dst": String::from_utf8(KDF_DST.to_vec()).unwrap(),
            "test_dealer_dst": String::from_utf8(TEST_DEALER_DST.to_vec()).unwrap(),
            "wire_version": WIRE_VERSION, "kind_share": KIND_SHARE, "kind_partial": KIND_PARTIAL,
            "share_len": SHARE_LEN, "partial_len": PARTIAL_LEN,
        },
        "hash_input": [
            hash_input_case(b""),
            hash_input_case(b"abc"),
            hash_input_case(&(0..=255u8).collect::<Vec<_>>()),
        ],
        "rounding": rounding_cases(),
        "xi_lambda": xi_lambda_cases(),
        "end_to_end": [
            end_to_end_case(b"kat-seed-n4", 4, b"ACE-PQPRF-v1 KAT input #1"),
            end_to_end_case(b"kat-seed-n10", 10, b"ACE-PQPRF-v1 KAT input #2"),
        ],
        "robust_decode": robust_cases(),
    })
}

#[test]
fn kat_fixture_matches() {
    let expected: Value = serde_json::from_str(FIXTURE).expect("fixture parses");
    let got = build();
    assert!(got == expected, "KAT mismatch: a frozen convention changed (see SPEC.md). Regenerate only with a version bump.");
    assert_eq!(expected["params"]["q_hex"], Q_HEX);
    assert_eq!(
        expected["params"]["q_dec"],
        "630646253582802659741402643514281393121333538491601957180938082073745205016810583546044400795649"
    );
}

#[test]
#[ignore]
fn regenerate_kat_fixture() {
    let s = serde_json::to_string_pretty(&build()).unwrap() + "\n";
    std::fs::write(FIXTURE_PATH, s).unwrap();
}

// ---------------------------------------------------------------------------------------------
// DKR Option C (SPEC.md §10): test-fixtures/pilvi-dkr-c-kat-v1.json
//   regenerate: cargo test -p pilvi regenerate_dkr_kat_fixture -- --ignored
// ---------------------------------------------------------------------------------------------

const DKR_FIXTURE: &str = include_str!("../../../test-fixtures/pilvi-dkr-c-kat-v1.json");
const DKR_FIXTURE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test-fixtures/pilvi-dkr-c-kat-v1.json"
);
const DKR_JUNK_DST: &[u8] = b"ACE-PQPRF-v1/KAT-DKR-JUNK";

/// Junk opening for old slot i: NTT-domain canonical values sampled (§2.3) from
/// SHAKE256("ACE-PQPRF-v1/KAT-DKR-JUNK" ‖ i).
fn dkr_junk(i: u8) -> Share {
    let mut s = crate::hash::UniformSampler::new(DKR_JUNK_DST, &[i]);
    Share {
        idx: i,
        s: crate::sharing::sample_polys(RANK, &mut || s.next()),
    }
}

fn pq_rq_digest(coeff: &[Vec<u64>], ring_elems: &[usize]) -> String {
    let mut b = Vec::new();
    for &k in ring_elems {
        for l in &coeff[k] {
            b.extend_from_slice(&l.to_le_bytes());
        }
    }
    sha3(&b)
}

struct DkrCase<'a> {
    old_seed: &'a [u8],
    n: usize,
    n_new: usize,
    dealer_prefix: &'a [u8],
    junk: &'a [u8],
    missing: &'a [u8],
    prf_input: &'a [u8],
}

fn dkr_case(c: DkrCase<'_>, session: [u8; 32]) -> Value {
    let (n, n_new) = (c.n, c.n_new);
    let th = Threshold::for_committee(n).unwrap();
    let th_new = Threshold::for_committee(n_new).unwrap();
    let (key, old_shares) = deal_from_seed(c.old_seed, n, th.t).unwrap();
    let mut dealers_json = Vec::new();
    let mut dealt = Vec::new();
    for j in 0..th.t as u8 {
        let mut seed = c.dealer_prefix.to_vec();
        seed.push(j);
        let d = DualPolynomial::from_seed(&seed, th.t, th_new.t).unwrap();
        let (a, b) = d.deal(n, n_new).unwrap();
        let co = d.coefficients_pq_rq();
        let body = |s: &Share| sha3(&crate::serialize::module_body(&s.s));
        dealers_json.push(json!({
            "seed_hex": hex::encode(&seed),
            "coeff_pq_rq_ring0_ring53_sha3": co.iter().map(|c| pq_rq_digest(c, &[0, RANK - 1])).collect::<Vec<_>>(),
            "old_eval_body_sha3": a.iter().map(body).collect::<Vec<_>>(),
            "new_eval_body_sha3": b.iter().map(body).collect::<Vec<_>>(),
        }));
        dealt.push((a, b));
    }
    let y: Vec<Share> = (0..n)
        .map(|i| {
            let parts: Vec<&Share> = dealt.iter().map(|(a, _)| &a[i]).collect();
            masked_opening(&aggregate(&parts).unwrap(), &old_shares[i]).unwrap()
        })
        .collect();
    let received: Vec<Share> = y
        .iter()
        .filter(|s| !c.missing.contains(&s.idx))
        .map(|s| {
            if c.junk.contains(&s.idx) {
                dkr_junk(s.idx)
            } else {
                s.clone()
            }
        })
        .collect();
    let out = decode_masked_openings(&received, n, th.t, th.f, &[0x5a; 32]).unwrap();
    assert_eq!(out.disagreeing, c.junk.to_vec());
    let xb = out.x.to_bytes();
    let new_shares: Vec<Share> = (0..n_new)
        .map(|k| {
            let parts: Vec<&Share> = dealt.iter().map(|(_, b)| &b[k]).collect();
            assemble_new_share(&aggregate(&parts).unwrap(), &out.x)
        })
        .collect();
    let yin = hash_input(c.prf_input);
    let parts: Vec<(u8, Partial)> = new_shares
        .iter()
        .map(|s| (s.index(), par_eval(s, &yin)))
        .collect();
    let v = robust_decode(&parts, n_new, th_new.t, th_new.f).unwrap();
    assert_eq!(v, prf_direct(&key, &yin));
    let openings: Vec<Value> = y
        .iter()
        .map(|s| {
            let w = serialize_masked_opening(s);
            json!({"i": s.idx, "wire_sha3": sha3(&w), "wire_first64_hex": hex::encode(&w[..64])})
        })
        .collect();
    json!({
        "old": {"seed_hex": hex::encode(c.old_seed), "n": n, "t": th.t, "f": th.f},
        "new": {"n": n_new, "t": th_new.t, "f": th_new.f},
        "dealers_q_rho": dealers_json,
        "masked_openings": openings,
        "received": {"junk_slots": c.junk, "missing_slots": c.missing},
        "expected": {
            "disagreeing": out.disagreeing,
            "x_body_sha3": sha3(&xb),
            "x_body_first64_hex": hex::encode(&xb[..64]),
            "session_hex": hex::encode(session),
            "digest_hex": hex::encode(opening_digest(&session, &out.x)),
        },
        "new_share_wire_sha3": new_shares.iter().map(|s| sha3(&serialize_share(s))).collect::<Vec<_>>(),
        "prf_check": {"x_hex": hex::encode(c.prf_input), "prf_value_hex": hex::encode(v.as_bytes())},
    })
}

fn build_dkr() -> Value {
    let session: [u8; 32] = core::array::from_fn(|i| i as u8);
    let case_a = DkrCase {
        old_seed: b"kat-seed-n4",
        n: 4,
        n_new: 7,
        dealer_prefix: b"kat-dkr-dealer-a",
        junk: &[1],
        missing: &[],
        prf_input: b"ACE-PQPRF-v1 KAT input #1",
    };
    let case_b = DkrCase {
        old_seed: b"kat-seed-n10",
        n: 10,
        n_new: 13,
        dealer_prefix: b"kat-dkr-dealer-b",
        junk: &[0, 7],
        missing: &[4],
        prf_input: b"ACE-PQPRF-v1 KAT input #2",
    };
    json!({
        "description": "Known-answer vectors for ACE-PQPRF-v1 DKR Option C (mask-and-open). See worker-components/pilvi/SPEC.md §10. Junk opening for old slot i = module element whose NTT-domain canonical values are sampled (SPEC §2.3) from SHAKE256(\"ACE-PQPRF-v1/KAT-DKR-JUNK\" || [i]). Dealer j of Q_rho uses DualPolynomial seed = dealer seed prefix || [j]. sha3 = SHA3-256 hex.",
        "version": "ACE-PQPRF-v1",
        "params": {
            "dual_deal_dst": String::from_utf8(DKR_DUAL_DEAL_DST.to_vec()).unwrap(),
            "digest_dst": String::from_utf8(DKR_DIGEST_DST.to_vec()).unwrap(),
            "kind_masked_opening": KIND_MASKED_OPENING,
            "module_body_len": MODULE_BODY_LEN,
        },
        "cases": [dkr_case(case_a, session), dkr_case(case_b, session)],
    })
}

#[test]
fn dkr_kat_fixture_matches() {
    let expected: Value = serde_json::from_str(DKR_FIXTURE).expect("fixture parses");
    assert!(
        build_dkr() == expected,
        "DKR KAT mismatch: a frozen convention changed (see SPEC.md §10)."
    );
    // Cross-link: resharing preserves the PRF values of the base KAT.
    let base: Value = serde_json::from_str(FIXTURE).unwrap();
    let cases = expected["cases"].as_array().unwrap();
    for (case, e2e) in cases.iter().zip(base["end_to_end"].as_array().unwrap()) {
        assert_eq!(case["prf_check"]["x_hex"], e2e["x_hex"]);
        assert_eq!(case["prf_check"]["prf_value_hex"], e2e["prf_value_hex"]);
    }
}

#[test]
#[ignore]
fn regenerate_dkr_kat_fixture() {
    let s = serde_json::to_string_pretty(&build_dkr()).unwrap() + "\n";
    std::fs::write(DKR_FIXTURE_PATH, s).unwrap();
}
