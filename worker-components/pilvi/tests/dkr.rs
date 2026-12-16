// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! DKR Option C (mask-and-open) end-to-end tests with a trusted old-committee dealer.

use pilvi::*;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

struct Old {
    th: Threshold,
    key: PrfKey,
    shares: Vec<Share>,
}

struct Reshare {
    /// ρ_i = Σ_{j∈Q_ρ} a_j(β_i) for every old slot i.
    rho: Vec<Share>,
    /// y_i = s_i + ρ_i for every old slot i (honest).
    y: Vec<Share>,
    /// Σ_{j∈Q_ρ} b_j(β_k) for every new slot k.
    b_sum: Vec<Share>,
}

fn old_committee(n: usize, rng: &mut ChaCha20Rng) -> Old {
    let th = Threshold::for_committee(n).unwrap();
    let key = PrfKey::random(rng);
    let shares = deal(&key, n, th.t, rng).unwrap();
    Old { th, key, shares }
}

/// Q_ρ = n − f dual dealings (the fewest `pq_dkr` accepts; the math is the same for any size,
/// and the KAT of SPEC.md §10.6 uses t); returns the honest masked openings and the new-side
/// sums.
fn reshare(old: &Old, n_new: usize, rng: &mut ChaCha20Rng) -> Reshare {
    let t_new = threshold(n_new);
    let dealers: Vec<DualPolynomial> = (0..old.th.n - old.th.f)
        .map(|_| DualPolynomial::random(old.th.t, t_new, rng).unwrap())
        .collect();
    let dealt: Vec<(Vec<Share>, Vec<Share>)> = dealers
        .iter()
        .map(|d| d.deal(old.th.n, n_new).unwrap())
        .collect();
    let rho: Vec<Share> = (0..old.th.n)
        .map(|i| {
            let parts: Vec<&Share> = dealt.iter().map(|(a, _)| &a[i]).collect();
            aggregate(&parts).unwrap()
        })
        .collect();
    let y = rho
        .iter()
        .zip(&old.shares)
        .map(|(rho_i, s_i)| masked_opening(rho_i, s_i).unwrap())
        .collect();
    let b_sum = (0..n_new)
        .map(|k| {
            let parts: Vec<&Share> = dealt.iter().map(|(_, b)| &b[k]).collect();
            aggregate(&parts).unwrap()
        })
        .collect();
    Reshare { rho, y, b_sum }
}

/// A uniformly random module element at slot `idx`, via a seeded dealing.
fn junk_at(idx: u8, rng: &mut ChaCha20Rng) -> Share {
    let seed: [u8; 32] = rng.gen();
    DualPolynomial::from_seed(&seed, 1, 1)
        .unwrap()
        .eval_old(idx)
        .unwrap()
}

/// y with a sparse error: the least significant bit of one random NTT-domain element flipped
/// (via the wire format), i.e. an error of ±1 in a single one of the 13,824 coordinates.
fn perturbed(y: &Share, rng: &mut ChaCha20Rng) -> Share {
    let mut b = serialize_masked_opening(y);
    let e = rng.gen_range(0..RANK * PHI);
    let bit = e * Q_BITS;
    b[HEADER_LEN + bit / 8] ^= 1 << (bit % 8);
    deserialize_masked_opening(&b).expect("still canonical w.o.p.")
}

/// The module element `x` as a share at slot 0 (same body, share header).
fn as_share(x: &OpenedValue) -> Share {
    let mut w = vec![WIRE_VERSION, KIND_SHARE, 0];
    w.extend_from_slice(&x.to_bytes());
    deserialize_share(&w).unwrap()
}

fn prf_via(shares: &[Share], th: Threshold, x: &[u8]) -> PrfValue {
    let y = hash_input(x);
    let parts: Vec<(u8, Partial)> = shares
        .iter()
        .map(|s| (s.index(), par_eval(s, &y)))
        .collect();
    robust_decode(&parts, th.n, th.t, th.f).unwrap()
}

/// Fault patterns applied by the senders toward one particular new holder. Every pattern has at
/// most f faulty (wrong or missing) senders in total.
fn received_for(
    holder: usize,
    honest: &[Share],
    th: Threshold,
    rng: &mut ChaCha20Rng,
) -> (Vec<Share>, Vec<u8>) {
    let n = th.n;
    let f = th.f;
    let mut faulty: Vec<usize> = Vec::new();
    while faulty.len() < f {
        let i = rng.gen_range(0..n);
        if !faulty.contains(&i) {
            faulty.push(i);
        }
    }
    let pattern = holder % 5;
    let mut out = Vec::new();
    let mut bad = Vec::new();
    for (i, y) in honest.iter().enumerate() {
        let pos = faulty.iter().position(|&b| b == i);
        match (pattern, pos) {
            (_, None) | (0, _) => out.push(y.clone()),
            // all f faulty senders send junk (different junk to each holder: equivocation)
            (1, Some(_)) => {
                out.push(junk_at(i as u8, rng));
                bad.push(i as u8);
            }
            // all f faulty senders are silent
            (2, Some(_)) => {}
            // half junk, half silent
            (3, Some(p)) => {
                if p % 2 == 0 {
                    out.push(junk_at(i as u8, rng));
                    bad.push(i as u8);
                }
            }
            // sparse errors: ±1 in a single coordinate
            (_, Some(_)) => {
                out.push(perturbed(y, rng));
                bad.push(i as u8);
            }
        }
    }
    // Arrival order is arbitrary.
    for i in (1..out.len()).rev() {
        let j = rng.gen_range(0..=i);
        out.swap(i, j);
    }
    bad.sort();
    (out, bad)
}

fn end_to_end(n: usize, n_new: usize, holders_to_decode: usize, seed: u64) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let old = old_committee(n, &mut rng);
    let th_new = Threshold::for_committee(n_new).unwrap();
    let rs = reshare(&old, n_new, &mut rng);
    let session: [u8; 32] = rng.gen();

    let mut reference: Option<(OpenedValue, [u8; 32])> = None;
    for k in 0..holders_to_decode.min(n_new) {
        let (received, expected_bad) = received_for(k, &rs.y, old.th, &mut rng);
        let pi_seed: [u8; 32] = rng.gen();
        let out = decode_masked_openings(&received, n, old.th.t, old.th.f, &pi_seed).unwrap();
        assert_eq!(out.disagreeing, expected_bad, "holder {k}");
        let d = opening_digest(&session, &out.x);
        match &reference {
            None => reference = Some((out.x.clone(), d)),
            Some((x0, d0)) => {
                assert!(x0.ct_eq(&out.x), "holder {k} decoded a different x");
                assert_eq!(*d0, d);
            }
        }
    }
    let (x, _) = reference.unwrap();
    let new_shares: Vec<Share> = rs.b_sum.iter().map(|b| assemble_new_share(b, &x)).collect();

    for i in 0..3 {
        let input = format!("dkr-{n}-{n_new}-{i}");
        let direct = prf_direct(&old.key, &hash_input(input.as_bytes()));
        assert_eq!(prf_via(&old.shares, old.th, input.as_bytes()), direct);
        assert_eq!(
            prf_via(&new_shares, th_new, input.as_bytes()),
            direct,
            "new committee PRF differs"
        );
    }
}

#[test]
fn reshare_4_to_7() {
    for seed in 0..5 {
        end_to_end(4, 7, 7, 1000 + seed);
    }
}

#[test]
fn reshare_10_to_13() {
    end_to_end(10, 13, 13, 2);
}

#[test]
fn reshare_20_to_20() {
    end_to_end(20, 20, 20, 3);
}

#[test]
fn reshare_shrinks_and_degenerate_thresholds() {
    end_to_end(13, 4, 4, 4); // t = 5 → t' = 2
    end_to_end(3, 4, 4, 5); // t = 1 (f = 0) → t' = 2
    end_to_end(4, 1, 1, 6); // t' = 1
}

#[test]
fn f_plus_one_junk_is_rejected_at_n_eq_t_plus_2f() {
    for n in [4usize, 7, 10, 19] {
        let mut rng = ChaCha20Rng::seed_from_u64(100 + n as u64);
        let old = old_committee(n, &mut rng);
        let Threshold { t, f, .. } = old.th;
        assert_eq!(n, t + 2 * f);
        let rs = reshare(&old, 4, &mut rng);
        for trial in 0..3 {
            let mut received = rs.y.clone();
            let mut bad = Vec::new();
            while bad.len() < f + 1 {
                let i = rng.gen_range(0..n);
                if !bad.contains(&i) {
                    bad.push(i);
                }
            }
            for &i in &bad {
                received[i] = if trial == 2 {
                    perturbed(&rs.y[i], &mut rng)
                } else {
                    junk_at(i as u8, &mut rng)
                };
            }
            let pi_seed: [u8; 32] = rng.gen();
            assert_eq!(
                decode_masked_openings(&received, n, t, f, &pi_seed).unwrap_err(),
                Error::NoConsistentSet,
                "n={n} trial={trial}"
            );
            // f+1 silent: not enough values.
            let fewer: Vec<Share> = rs.y[..n - f - 1].to_vec();
            assert!(matches!(
                decode_masked_openings(&fewer, n, t, f, &pi_seed),
                Err(Error::NotEnoughResponses { .. })
            ));
        }
    }
}

#[test]
fn decoder_input_validation() {
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let old = old_committee(4, &mut rng);
    let rs = reshare(&old, 4, &mut rng);
    let seed = [0u8; 32];
    let mut dup = rs.y.clone();
    dup[1] = rs.y[0].clone();
    assert_eq!(
        decode_masked_openings(&dup, 4, 2, 1, &seed).unwrap_err(),
        Error::DuplicateIndex(0)
    );
    assert_eq!(
        decode_masked_openings(&rs.y, 3, 2, 1, &seed).unwrap_err(),
        Error::InvalidParameters("robust decoding needs n ≥ t + 2f")
    );
    assert_eq!(
        decode_masked_openings(&rs.y, 3, 1, 1, &seed).unwrap_err(),
        Error::InvalidIndex(3)
    );
    assert!(matches!(
        decode_masked_openings(&rs.y, 4, 0, 1, &seed),
        Err(Error::InvalidParameters(_))
    ));
    // masked_opening / aggregate slot checks
    assert!(masked_opening(&rs.y[0], &old.shares[1]).is_err());
    assert!(aggregate(&[&rs.y[0], &rs.y[1]]).is_err());
    assert!(aggregate::<Share>(&[]).is_err());
    // DualPolynomial parameter checks
    assert!(DualPolynomial::random(0, 2, &mut rng).is_err());
    assert!(DualPolynomial::random(2, 8, &mut rng).is_err());
    let d = DualPolynomial::from_seed(b"s", 3, 2).unwrap();
    assert!(d.deal(2, 4).is_err()); // n < t
    assert!(d.deal(4, 21).is_err());
    assert!(d.eval_old(20).is_err());
}

#[test]
fn dual_polynomial_shares_its_constant() {
    // Reconstructing a(0) from old evaluations and b(0) from new evaluations gives the same ρ:
    // check through the PRF of the two sharings (a(0) = b(0) ⇒ equal PRF values).
    let mut rng = ChaCha20Rng::seed_from_u64(8);
    let d = DualPolynomial::random(3, 5, &mut rng).unwrap();
    let (old, new) = d.deal(7, 13).unwrap();
    let x = b"dual-constant";
    assert_eq!(
        prf_via(&old, Threshold::for_committee(7).unwrap(), x),
        prf_via(&new, Threshold::for_committee(13).unwrap(), x)
    );
    // Seeded dealing is deterministic.
    let d1 = DualPolynomial::from_seed(b"seed", 2, 3).unwrap();
    let d2 = DualPolynomial::from_seed(b"seed", 2, 3).unwrap();
    assert!(d1.eval_new(5).unwrap().ct_eq(&d2.eval_new(5).unwrap()));
    assert_eq!(d1.coefficients_pq_rq(), d2.coefficients_pq_rq());
    assert_eq!(d1.coefficients_pq_rq().len(), 2 + 3 - 1);
}

#[test]
fn masked_opening_and_opened_value_serialization() {
    let mut rng = ChaCha20Rng::seed_from_u64(9);
    let old = old_committee(4, &mut rng);
    let rs = reshare(&old, 4, &mut rng);
    let b = serialize_masked_opening(&rs.y[2]);
    assert_eq!(b.len(), SHARE_LEN);
    assert_eq!(&b[..3], &[WIRE_VERSION, KIND_MASKED_OPENING, 2]);
    let back = deserialize_masked_opening(&b).unwrap();
    assert!(back.ct_eq(&rs.y[2]));
    assert!(matches!(deserialize_share(&b), Err(Error::Malformed(_))));
    assert!(matches!(
        deserialize_masked_opening(&serialize_share(&old.shares[0])),
        Err(Error::Malformed(_))
    ));

    let out = decode_masked_openings(&rs.y, 4, 2, 1, &[1u8; 32]).unwrap();
    let xb = out.x.to_bytes();
    assert_eq!(xb.len(), MODULE_BODY_LEN);
    assert!(OpenedValue::from_bytes(&xb).unwrap().ct_eq(&out.x));
    assert!(OpenedValue::from_bytes(&xb[1..]).is_err());
    // Digest binds the session.
    assert_ne!(
        opening_digest(&[0u8; 32], &out.x),
        opening_digest(&[1u8; 32], &out.x)
    );
}

#[test]
fn opened_value_is_r_plus_rho() {
    // x = Δ(0) = r + ρ. Decoded on their own, the old shares s_i (on S) give r and the mask sums
    // ρ_i (on A) give ρ; the masked openings y_i = s_i + ρ_i (on Δ = S + A) give their sum.
    let mut rng = ChaCha20Rng::seed_from_u64(10);
    let old = old_committee(7, &mut rng);
    let rs = reshare(&old, 5, &mut rng);
    let Threshold { n, t, f } = old.th;
    let x = decode_masked_openings(&rs.y, n, t, f, &[2u8; 32])
        .unwrap()
        .x;
    let r = decode_masked_openings(&old.shares, n, t, f, &[3u8; 32])
        .unwrap()
        .x;
    let rho = decode_masked_openings(&rs.rho, n, t, f, &[4u8; 32])
        .unwrap()
        .x;
    let r_plus_rho = masked_opening(&as_share(&rho), &as_share(&r)).unwrap();
    assert!(as_share(&x).ct_eq(&r_plus_rho));
    assert!(!x.ct_eq(&r));
    // The new shares s'_k = x − B(β'_k) lie on S' = x − B, whose constant is x − ρ = r.
    let th_new = Threshold::for_committee(5).unwrap();
    let new_shares: Vec<Share> = rs.b_sum.iter().map(|b| assemble_new_share(b, &x)).collect();
    let s_new =
        decode_masked_openings(&new_shares, th_new.n, th_new.t, th_new.f, &[5u8; 32]).unwrap();
    assert!(s_new.disagreeing.is_empty());
    assert!(s_new.x.ct_eq(&r));
}
