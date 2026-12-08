// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! End-to-end correctness, robustness and serialization tests (trusted test dealer).

use pilvi::*;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

const MASK_P: u128 = (1u128 << LOG_P) - 1;

struct Setup {
    th: Threshold,
    key: PrfKey,
    shares: Vec<Share>,
}

fn setup(n: usize, seed: u64) -> Setup {
    let th = Threshold::for_committee(n).unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let key = PrfKey::random(&mut rng);
    let shares = deal(&key, n, th.t, &mut rng).unwrap();
    Setup { th, key, shares }
}

fn eval_all(st: &Setup, x: &[u8]) -> (PrfValue, Vec<(u8, Partial)>) {
    let y = hash_input(x);
    let v = prf_direct(&st.key, &y);
    let parts = st
        .shares
        .iter()
        .map(|s| (s.index(), par_eval(s, &y)))
        .collect();
    (v, parts)
}

fn random_subset(rng: &mut ChaCha20Rng, n: usize, t: usize) -> Vec<usize> {
    let mut s = Vec::new();
    while s.len() < t {
        let x = rng.gen_range(0..n);
        if !s.contains(&x) {
            s.push(x);
        }
    }
    s
}

/// Rec over t-subsets equals the direct PRF ⌊ξ·rᵀy⌉_2.
fn rec_matches_direct(n: usize, inputs: usize, random_subsets: usize, exhaustive_first: bool) {
    let st = setup(n, 100 + n as u64);
    let t = st.th.t;
    let mut rng = ChaCha20Rng::seed_from_u64(5);
    let mut checked = 0;
    for inp in 0..inputs {
        let x = format!("input-{n}-{inp}");
        let (v, parts) = eval_all(&st, x.as_bytes());
        let mut check = |sub: &[usize]| {
            let sel: Vec<(u8, &Partial)> = sub.iter().map(|&j| (parts[j].0, &parts[j].1)).collect();
            assert_eq!(
                reconstruct(&sel).unwrap(),
                v,
                "n={n} subset {sub:?} input {inp}"
            );
            checked += 1;
        };
        if exhaustive_first && inp == 0 {
            let all: Vec<usize> = (0..n).collect();
            let mut idx: Vec<usize> = (0..t).collect();
            loop {
                check(&idx.iter().map(|&i| all[i]).collect::<Vec<_>>());
                let mut i = t;
                while i > 0 && idx[i - 1] == i - 1 + n - t {
                    i -= 1;
                }
                if i == 0 {
                    break;
                }
                idx[i - 1] += 1;
                for j in i..t {
                    idx[j] = idx[j - 1] + 1;
                }
            }
        }
        for _ in 0..random_subsets {
            check(&random_subset(&mut rng, n, t));
        }
        // Full robust decode on all responses.
        assert_eq!(robust_decode(&parts, n, t, st.th.f).unwrap(), v);
    }
    assert!(checked > 0);
}

#[test]
fn rec_matches_direct_n4_t2() {
    rec_matches_direct(4, 8, 10, true);
}

#[test]
fn rec_matches_direct_n10_t4() {
    rec_matches_direct(10, 4, 40, true);
}

#[test]
fn rec_matches_direct_n20_t7() {
    rec_matches_direct(20, 2, 150, false);
}

/// All C(20,7) = 77,520 subsets for one input. Slow in debug builds:
///   cargo test -p pilvi --release -- --ignored exhaustive
#[test]
#[ignore]
fn rec_matches_direct_n20_t7_exhaustive() {
    rec_matches_direct(20, 1, 0, true);
}

fn junk(rng: &mut ChaCha20Rng) -> Partial {
    let mut c = [0u128; PHI];
    for x in c.iter_mut() {
        *x = rng.gen::<u128>() & MASK_P;
    }
    Partial::from_coefficients(c).unwrap()
}

#[test]
fn robust_decoding_tolerates_f_faults() {
    for n in [4usize, 7, 10, 20] {
        let st = setup(n, 200 + n as u64);
        let Threshold { t, f, .. } = st.th;
        let mut rng = ChaCha20Rng::seed_from_u64(6 + n as u64);
        let (v, parts) = eval_all(&st, format!("robust-{n}").as_bytes());

        // Honest: exactly the first t+f responses.
        assert_eq!(robust_decode(&parts[..t + f], n, t, f).unwrap(), v);

        // f missing responses (the last f), everything else honest.
        assert_eq!(robust_decode(&parts[..n - f], n, t, f).unwrap(), v);

        // f junk partials that arrive first, all n responses present.
        let mut bad: Vec<(u8, Partial)> = parts.clone();
        for b in bad.iter_mut().take(f) {
            b.1 = junk(&mut rng);
        }
        assert_eq!(
            robust_decode(&bad, n, t, f).unwrap(),
            v,
            "n={n}: junk-first"
        );
        if f > 0 {
            // With only the first t+f responses, the junk is detected (no false value).
            assert_eq!(
                robust_decode(&bad[..t + f], n, t, f),
                Err(Error::NoConsistentSet)
            );
        }

        // f bad partials at random positions, plus shuffled order.
        let mut bad2: Vec<(u8, Partial)> = parts.clone();
        for j in random_subset(&mut rng, n, f) {
            bad2[j].1 = junk(&mut rng);
        }
        for i in (1..bad2.len()).rev() {
            let j = rng.gen_range(0..=i);
            bad2.swap(i, j);
        }
        assert_eq!(
            robust_decode(&bad2, n, t, f).unwrap(),
            v,
            "n={n}: random bad positions"
        );

        // Adversarial small perturbations: one partial shifted by 2^93 in one coefficient (flips
        // rounding in some subsets). Either detected or the true value, never a wrong value.
        if f > 0 {
            let mut tgt: Vec<(u8, Partial)> = parts[..t + f].to_vec();
            let mut c = *tgt[t - 1].1.coefficients();
            c[0] = (c[0] + (1u128 << 93)) & MASK_P;
            tgt[t - 1].1 = Partial::from_coefficients(c).unwrap();
            match robust_decode(&tgt, n, t, f) {
                Ok(w) => assert_eq!(w, v, "UNSOUND: consistent but wrong value"),
                Err(e) => assert_eq!(e, Error::NoConsistentSet),
            }
            // f faults split between bad and missing: ⌈f/2⌉ junk, ⌊f/2⌋ silent.
            let missing = f / 2;
            let mut mixed: Vec<(u8, Partial)> = parts[..n - missing].to_vec();
            for b in mixed.iter_mut().take(f - missing) {
                b.1 = junk(&mut rng);
            }
            assert_eq!(
                robust_decode(&mixed, n, t, f).unwrap(),
                v,
                "n={n}: mixed bad + missing"
            );
        }
    }
}

#[test]
fn robust_decoding_beyond_f_never_returns_wrong_value() {
    // f+1 junk partials among the first t+f+1 responses: there is no all-honest (t+f)-set.
    for n in [4usize, 10] {
        let st = setup(n, 300 + n as u64);
        let Threshold { t, f, .. } = st.th;
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let (_, parts) = eval_all(&st, b"beyond-f");
        let mut bad: Vec<(u8, Partial)> = parts[..t + f].to_vec();
        for b in bad.iter_mut().take(f + 1) {
            b.1 = junk(&mut rng);
        }
        assert_eq!(robust_decode(&bad, n, t, f), Err(Error::NoConsistentSet));
    }
}

#[test]
fn robust_decoding_input_validation() {
    let st = setup(4, 400);
    let (_, parts) = eval_all(&st, b"validation");
    let (t, f) = (2, 1);
    assert_eq!(
        robust_decode(&parts[..2], 4, t, f),
        Err(Error::NotEnoughResponses { got: 2, need: 3 })
    );
    let mut dup = parts[..3].to_vec();
    dup[2].0 = dup[0].0;
    assert_eq!(
        robust_decode(&dup, 4, t, f),
        Err(Error::DuplicateIndex(dup[0].0))
    );
    let mut oob = parts[..3].to_vec();
    oob[1].0 = 4;
    assert_eq!(robust_decode(&oob, 4, t, f), Err(Error::InvalidIndex(4)));
    assert!(matches!(
        robust_decode(&parts, 4, 2, 2),
        Err(Error::InvalidParameters(_))
    ));
    assert!(matches!(
        robust_decode(&parts, 4, 0, 1),
        Err(Error::InvalidParameters(_))
    ));
    assert!(matches!(
        robust_decode(&parts, 21, 7, 6),
        Err(Error::InvalidParameters(_))
    ));
    assert!(matches!(
        robust_decode(&parts, 20, 8, 6),
        Err(Error::InvalidParameters(_))
    ));
    // reconstruct validation
    assert!(matches!(
        reconstruct::<Partial>(&[]),
        Err(Error::InvalidParameters(_))
    ));
    let mut r = parts[..2].to_vec();
    r[1].0 = r[0].0;
    assert!(matches!(reconstruct(&r), Err(Error::DuplicateIndex(_))));
    let mut r = parts[..2].to_vec();
    r[1].0 = 20;
    assert!(matches!(reconstruct(&r), Err(Error::InvalidIndex(20))));
    assert!(Partial::from_coefficients([1u128 << 95; PHI]).is_err());
}

#[test]
fn dealer_validation() {
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let key = PrfKey::random(&mut rng);
    assert!(deal(&key, 0, 1, &mut rng).is_err());
    assert!(deal(&key, 21, 7, &mut rng).is_err());
    assert!(deal(&key, 20, 8, &mut rng).is_err());
    assert!(deal(&key, 3, 4, &mut rng).is_err());
    assert!(deal_from_seed(b"x", 4, 0).is_err());
}

#[test]
fn deterministic_dealer_is_deterministic() {
    let (k1, s1) = deal_from_seed(b"seed", 4, 2).unwrap();
    let (k2, s2) = deal_from_seed(b"seed", 4, 2).unwrap();
    let (_, s3) = deal_from_seed(b"seed2", 4, 2).unwrap();
    assert!(s1.iter().zip(&s2).all(|(a, b)| a.ct_eq(b)));
    assert!(!s1[0].ct_eq(&s3[0]));
    let y = hash_input(b"z");
    assert_eq!(prf_direct(&k1, &y), prf_direct(&k2, &y));
}

#[test]
fn serialization_roundtrip_and_strictness() {
    let st = setup(4, 500);
    let sb = serialize_share(&st.shares[1]);
    assert_eq!(sb.len(), SHARE_LEN);
    assert_eq!(SHARE_LEN, 3 + 500_192);
    assert_eq!(&sb[..3], &[WIRE_VERSION, KIND_SHARE, 1]);
    let back = deserialize_share(&sb).unwrap();
    assert_eq!(back.index(), 1);
    assert!(back.ct_eq(&st.shares[1]));
    // Same partials from the round-tripped share.
    let y = hash_input(b"ser");
    assert_eq!(par_eval(&back, &y), par_eval(&st.shares[1], &y));

    // Strictness: length, version, kind, index, non-canonical element.
    assert!(matches!(
        deserialize_share(&sb[..sb.len() - 1]),
        Err(Error::Malformed(_))
    ));
    let mut v = sb.to_vec();
    v[0] = 2;
    assert_eq!(
        deserialize_share(&v).err(),
        Some(Error::UnsupportedVersion(2))
    );
    let mut v = sb.to_vec();
    v[1] = KIND_PARTIAL;
    assert!(matches!(deserialize_share(&v), Err(Error::Malformed(_))));
    let mut v = sb.to_vec();
    v[2] = 20;
    assert_eq!(deserialize_share(&v).err(), Some(Error::InvalidIndex(20)));
    let mut v = sb.to_vec();
    for b in v[3..3 + 40].iter_mut() {
        *b = 0xff; // first element = 2^319 − 1 (≥ q) after 319-bit truncation
    }
    assert!(matches!(deserialize_share(&v), Err(Error::Malformed(_))));

    let (_, parts) = eval_all(&st, b"ser");
    let pb = serialize_partial(parts[2].0, &parts[2].1);
    assert_eq!(pb.len(), PARTIAL_LEN);
    assert_eq!(PARTIAL_LEN - HEADER_LEN, 3040);
    assert_eq!(&pb[..3], &[WIRE_VERSION, KIND_PARTIAL, 2]);
    let (idx, p) = deserialize_partial(&pb).unwrap();
    assert_eq!(idx, 2);
    assert_eq!(p, parts[2].1);
    assert!(matches!(
        deserialize_partial(&pb[..100]),
        Err(Error::Malformed(_))
    ));
    let mut v = pb.clone();
    v[1] = KIND_SHARE;
    assert!(matches!(deserialize_partial(&v), Err(Error::Malformed(_))));
    // Any 3040-byte body decodes to coefficients < 2^95.
    let mut v = pb.clone();
    for b in v[3..].iter_mut() {
        *b = 0xff;
    }
    let (_, p) = deserialize_partial(&v).unwrap();
    assert!(p.coefficients().iter().all(|&c| c == MASK_P));
    assert_eq!(serialize_partial(2, &p), v);
}

#[test]
fn derive_output_binds_value_and_input() {
    let v = PrfValue::from_bytes([7u8; 32]);
    let a = derive_output(&v, b"x");
    assert_ne!(a, derive_output(&v, b"y"));
    assert_ne!(a, derive_output(&PrfValue::from_bytes([8u8; 32]), b"x"));
}

#[test]
fn prf_output_bits_look_balanced() {
    let st = setup(4, 600);
    let mut ones = 0u32;
    let inputs = 32;
    for i in 0..inputs {
        let (v, _) = eval_all(&st, format!("bal-{i}").as_bytes());
        ones += v.as_bytes().iter().map(|b| b.count_ones()).sum::<u32>();
    }
    let frac = ones as f64 / (inputs as f64 * 256.0);
    assert!((0.46..0.54).contains(&frac), "bit balance {frac}");
}
