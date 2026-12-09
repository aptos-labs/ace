// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Robust client decoding (spec §4.3; SPEC.md §5).
//!
//! Rule: output V iff there is a set S of at least t+f responders such that **every** t-subset
//! of S reconstructs to V.
//!
//! - Soundness: at most f responders are faulty, so S holds ≥ t honest ones; an all-honest
//!   t-subset reconstructs the true value (up to the Thm 5 failure probability ≤ 2^−64), and
//!   every t-subset of S agrees with it. Hence any accepted V is the true value, and the
//!   choice of S does not matter.
//! - Completeness: if ≥ t+f honest responses are present, S = those responders is accepted.
//!
//! If some S' ⊋ S of size > t+f satisfies the rule, so does each of its (t+f)-subsets, so it
//! suffices to search sets of size exactly t+f. Checking only "a few" t-subsets of S (the
//! spec's "optimistic path") is NOT sound and is deliberately not offered.

use crate::prf::{rec_unchecked, validate_indices, Partial, PrfValue};
use crate::{Error, MAX_N, MAX_T};
use core::borrow::Borrow;
use std::collections::HashMap;

/// Call `f` on every k-subset of 0..n (as sorted position lists) in lexicographic order until
/// it returns `false`.
pub(crate) fn for_each_subset(n: usize, k: usize, mut f: impl FnMut(&[usize]) -> bool) {
    if k > n {
        return;
    }
    let mut idx: Vec<usize> = (0..k).collect();
    loop {
        if !f(&idx) {
            return;
        }
        let mut i = k;
        while i > 0 && idx[i - 1] == i - 1 + n - k {
            i -= 1;
        }
        if i == 0 {
            return;
        }
        idx[i - 1] += 1;
        for j in i..k {
            idx[j] = idx[j - 1] + 1;
        }
    }
}

/// Check the (n, t, f) triple used for decoding: 1 ≤ t ≤ 7, n ≤ 20, n ≥ t + 2f.
pub(crate) fn check_params(n: usize, t: usize, f: usize) -> Result<(), Error> {
    if t == 0 || t > MAX_T {
        return Err(Error::InvalidParameters("t must be in 1..=7"));
    }
    if n > MAX_N {
        return Err(Error::InvalidParameters("n must be ≤ 20"));
    }
    if n < t + 2 * f {
        return Err(Error::InvalidParameters("robust decoding needs n ≥ t + 2f"));
    }
    Ok(())
}

/// Robust decoding of untrusted worker responses (spec §4.3).
///
/// `responses` are (committee slot, partial) pairs from distinct workers, in any order (put the
/// earliest arrivals first: the search tries the first t+f responses first). Searches all
/// (t+f)-subsets S of the responses and, for each, checks **all** C(t+f, t) t-subsets.
///
/// Errors: [`Error::NotEnoughResponses`] if fewer than t+f responses are given,
/// [`Error::NoConsistentSet`] if no S satisfies the rule (more than f faulty responses, or
/// too few honest responses yet: wait for more and retry).
///
/// Cost: C(t+f, t) reconstructions in the honest case (1716 at (20,7,6)); under faults, at
/// most C(m, t) distinct reconstructions (memoized) for m responses.
pub fn robust_decode<P: Borrow<Partial>>(
    responses: &[(u8, P)],
    n: usize,
    t: usize,
    f: usize,
) -> Result<PrfValue, Error> {
    check_params(n, t, f)?;
    validate_indices(responses.iter().map(|r| r.0), n)?;
    let m = responses.len();
    let need = t + f;
    if m < need {
        return Err(Error::NotEnoughResponses { got: m, need });
    }
    let refs: Vec<(u8, &Partial)> = responses.iter().map(|(i, p)| (*i, p.borrow())).collect();

    // Memo of t-subset values keyed by the bitmask of response positions (m ≤ 20).
    let mut memo: HashMap<u32, PrfValue> = HashMap::new();
    let mut eval = |abs: &[usize]| -> PrfValue {
        let mask: u32 = abs.iter().map(|&j| 1u32 << j).sum();
        memo.entry(mask)
            .or_insert_with(|| {
                let sub: Vec<(u8, &Partial)> = abs.iter().map(|&j| refs[j]).collect();
                rec_unchecked(&sub)
            })
            .clone()
    };

    let mut result: Option<PrfValue> = None;
    let mut abs = vec![0usize; t];
    for_each_subset(m, need, |sset| {
        let mut first: Option<PrfValue> = None;
        let mut consistent = true;
        for_each_subset(need, t, |sub| {
            for (a, &j) in abs.iter_mut().zip(sub) {
                *a = sset[j];
            }
            let v = eval(&abs);
            match &first {
                None => first = Some(v),
                Some(v0) => consistent = *v0 == v,
            }
            consistent
        });
        if consistent {
            result = first;
            false
        } else {
            true
        }
    });
    result.ok_or(Error::NoConsistentSet)
}

/// Number of k-subsets of an n-set.
pub fn binom(n: usize, k: usize) -> usize {
    if k > n {
        return 0;
    }
    let mut r = 1usize;
    for i in 0..k {
        r = r * (n - i) / (i + 1);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsets_enumeration() {
        for (n, k) in [(5, 2), (6, 3), (4, 4), (3, 0), (20, 7)] {
            let mut cnt = 0;
            let mut prev: Option<Vec<usize>> = None;
            for_each_subset(n, k, |s| {
                assert!(s.windows(2).all(|w| w[0] < w[1]));
                if let Some(p) = &prev {
                    assert!(p.as_slice() < s);
                }
                prev = Some(s.to_vec());
                cnt += 1;
                true
            });
            assert_eq!(cnt, binom(n, k), "({n},{k})");
        }
    }
}
