// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Criterion benches: worker per-request cost, client decoding, DKR decoding, pq_vss dealing.
//!
//!   cargo bench -p pilvi

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use pilvi::{
    aggregate, deal_from_seed, decode_masked_openings, hash_input, masked_opening, par_eval,
    reconstruct, robust_decode, serialize_partial, DualPolynomial, Partial, Share, Threshold, PHI,
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use std::time::Duration;

const X: &[u8] = b"bench-input: contract_id/account/label";

fn worker(c: &mut Criterion) {
    let (_, shares) = deal_from_seed(b"bench", 20, 7).unwrap();
    let share = &shares[3];
    let mut g = c.benchmark_group("worker");
    g.measurement_time(Duration::from_secs(8));
    g.bench_function("hash_input", |b| b.iter(|| hash_input(black_box(X))));
    let y = hash_input(X);
    g.bench_function("par_eval", |b| b.iter(|| par_eval(share, black_box(&y))));
    g.bench_function("total_hash_par_eval_serialize", |b| {
        b.iter(|| {
            let y = hash_input(black_box(X));
            serialize_partial(share.index(), &par_eval(share, &y))
        })
    });
    g.finish();
}

fn partials(n: usize) -> (Threshold, Vec<(u8, Partial)>) {
    let th = Threshold::for_committee(n).unwrap();
    let (_, shares) = deal_from_seed(format!("bench-{n}").as_bytes(), n, th.t).unwrap();
    let y = hash_input(b"client-bench");
    let parts = shares
        .iter()
        .map(|s| (s.index(), par_eval(s, &y)))
        .collect();
    (th, parts)
}

fn junk(rng: &mut ChaCha20Rng) -> Partial {
    let mut c = [0u128; PHI];
    for x in c.iter_mut() {
        *x = rng.gen::<u128>() & ((1u128 << 95) - 1);
    }
    Partial::from_coefficients(c).unwrap()
}

fn client(c: &mut Criterion) {
    let mut g = c.benchmark_group("client");
    g.sample_size(20);
    for n in [4usize, 10, 20] {
        let (th, parts) = partials(n);
        let (t, f) = (th.t, th.f);
        let label = format!("n{n}_t{t}_f{f}");
        g.bench_function(format!("reconstruct_one_subset/{label}"), |b| {
            b.iter(|| reconstruct(black_box(&parts[..t])).unwrap())
        });
        // Honest case: the first t+f responses, all C(t+f, t) subsets checked.
        g.bench_function(format!("robust_decode_honest/{label}"), |b| {
            b.iter(|| robust_decode(black_box(&parts[..t + f]), n, t, f).unwrap())
        });
        // Active attack: f junk partials arrive first, all n responses available.
        if f > 0 {
            let mut rng = ChaCha20Rng::seed_from_u64(n as u64);
            let bad: Vec<(u8, Partial)> = parts
                .iter()
                .enumerate()
                .map(|(j, (i, p))| (*i, if j < f { junk(&mut rng) } else { p.clone() }))
                .collect();
            g.bench_function(format!("robust_decode_f_junk_first/{label}"), |b| {
                b.iter(|| robust_decode(black_box(&bad), n, t, f).unwrap())
            });
        }
    }
    g.finish();
}

fn dkr(c: &mut Criterion) {
    let (n, n_new) = (20usize, 20usize);
    let th = Threshold::for_committee(n).unwrap();
    let (_, old) = deal_from_seed(b"bench-dkr", n, th.t).unwrap();
    let dealers: Vec<DualPolynomial> = (0..th.t as u8)
        .map(|j| DualPolynomial::from_seed(&[j], th.t, th.t).unwrap())
        .collect();
    let dealt: Vec<_> = dealers.iter().map(|d| d.deal(n, n_new).unwrap()).collect();
    let y: Vec<Share> = (0..n)
        .map(|i| {
            let parts: Vec<&Share> = dealt.iter().map(|(a, _)| &a[i]).collect();
            masked_opening(&aggregate(&parts).unwrap(), &old[i]).unwrap()
        })
        .collect();
    let mut bad = y.clone();
    for (i, b) in bad.iter_mut().enumerate().take(th.f) {
        *b = DualPolynomial::from_seed(b"junk", 1, 1)
            .unwrap()
            .eval_old(i as u8)
            .unwrap();
    }
    let mut g = c.benchmark_group("dkr_n20_t7_f6");
    g.sample_size(20);
    g.bench_function("dual_deal_one_dealer_20_plus_20_evals", |b| {
        b.iter(|| dealers[0].deal(n, n_new).unwrap())
    });
    g.bench_function("decode_honest_20_openings", |b| {
        b.iter(|| decode_masked_openings(black_box(&y), n, th.t, th.f, &[1; 32]).unwrap())
    });
    g.bench_function("decode_f_junk_20_openings", |b| {
        b.iter(|| decode_masked_openings(black_box(&bad), n, th.t, th.f, &[1; 32]).unwrap())
    });
    g.bench_function("decode_f_missing_14_openings", |b| {
        b.iter(|| decode_masked_openings(black_box(&y[th.f..]), n, th.t, th.f, &[1; 32]).unwrap())
    });
    g.finish();
}

fn vss(c: &mut Criterion) {
    use pilvi::vss::{verify_plaintext, Dealing};
    let (seed, session) = ([3u8; 32], [4u8; 32]);
    let single = Dealing::single(&seed, &session, 20, 7, None).unwrap();
    let dual = Dealing::dual(&seed, &session, 20, 7, 20, 7).unwrap();
    let mut g = c.benchmark_group("vss_n20_t7");
    g.sample_size(10);
    g.bench_function("deal_single_20_positions", |b| {
        b.iter(|| Dealing::single(black_box(&seed), &session, 20, 7, None).unwrap())
    });
    g.bench_function("deal_dual_20_plus_20_positions", |b| {
        b.iter(|| Dealing::dual(black_box(&seed), &session, 20, 7, 20, 7).unwrap())
    });
    for (name, d, pos) in [
        ("verify_plaintext_single", &single, 13),
        ("verify_plaintext_dual_new_segment", &dual, 33),
    ] {
        let p = d.params();
        let pt = d.plaintext(pos).unwrap();
        g.bench_function(name, |b| {
            b.iter(|| {
                verify_plaintext(
                    &session,
                    &p,
                    d.commitments(),
                    d.z_hash(),
                    pos,
                    black_box(&pt),
                )
                .unwrap()
            })
        });
    }
    g.finish();
}

criterion_group!(benches, worker, client, dkr, vss);
criterion_main!(benches);
