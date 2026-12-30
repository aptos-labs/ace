// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `pq_vss` Π_LA dealer / recipient tests (SPEC.md §11): round trips in both modes, tampering,
//! reveal-path arguments, and end-to-end composition with DKG and DKR Option C.

use pilvi::vss::{
    commitment, plaintext_len, verify_opening, verify_plaintext, Dealing, Opening, Plaintext,
    ReceivedShare, Segment, VssParams, ELEMENT_LIMBS, MAX_ELEMENTS_PER_TX, OPENING_ELEMENTS,
};
use pilvi::*;

fn bytes32(tag: &str) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    Sha3_256::digest(tag.as_bytes()).into()
}

/// Every position's plaintext, verified as its recipient would.
fn verify_all(d: &Dealing) -> Vec<ReceivedShare> {
    let p = d.params();
    (0..p.num_positions())
        .map(|pos| {
            let pt = d.plaintext(pos).unwrap();
            assert_eq!(pt.len(), plaintext_len(&p));
            verify_plaintext(d.session(), &p, d.commitments(), d.z_hash(), pos, &pt).unwrap()
        })
        .collect()
}

fn prf_of(shares: &[Share], n: usize, x: &[u8]) -> PrfValue {
    let th = Threshold::for_committee(n).unwrap();
    let y = hash_input(x);
    let parts: Vec<(u8, Partial)> = shares
        .iter()
        .map(|s| (s.index(), par_eval(s, &y)))
        .collect();
    robust_decode(&parts, th.n, th.t, th.f).unwrap()
}

fn rec_subset(shares: &[Share], x: &[u8]) -> PrfValue {
    let y = hash_input(x);
    let parts: Vec<(u8, Partial)> = shares
        .iter()
        .map(|s| (s.index(), par_eval(s, &y)))
        .collect();
    reconstruct(&parts).unwrap()
}

fn segment_shares(r: &[ReceivedShare], seg: Segment) -> Vec<Share> {
    r.iter()
        .filter(|s| s.segment == seg)
        .map(|s| s.share.clone())
        .collect()
}

fn check_single_round_trip(n: usize) {
    let t = threshold(n);
    let session = bytes32(&format!("single session {n}"));
    let d = Dealing::single(&bytes32("seed"), &session, n, t, None).unwrap();
    assert_eq!(d.params(), VssParams::Single { n, t });
    assert_eq!(d.commitments().len(), n);
    assert_eq!(d.z().len(), t);
    let r = verify_all(&d);
    for (k, s) in r.iter().enumerate() {
        assert_eq!(s.segment, Segment::Single);
        assert_eq!(s.share.index() as usize, k);
    }
    // Robust decoding and the first / last t-subsets agree on the PRF value.
    let shares = segment_shares(&r, Segment::Single);
    let v = prf_of(&shares, n, b"x");
    assert_eq!(rec_subset(&shares[..t], b"x"), v);
    assert_eq!(rec_subset(&shares[n - t..], b"x"), v);

    // Deterministic: re-dealing gives identical bytes; another session does not.
    let again = Dealing::single(&bytes32("seed"), &session, n, t, None).unwrap();
    assert_eq!(again.commitments(), d.commitments());
    assert_eq!(again.z(), d.z());
    assert_eq!(
        *again.plaintext(n - 1).unwrap(),
        *d.plaintext(n - 1).unwrap()
    );
    let other = Dealing::single(&bytes32("seed"), &bytes32("other"), n, t, None).unwrap();
    assert_ne!(other.z_hash(), d.z_hash());
}

fn check_dual_round_trip(n: usize, n_new: usize) {
    let (t, t_new) = (threshold(n), threshold(n_new));
    let session = bytes32(&format!("dual session {n} {n_new}"));
    let d = Dealing::dual(&bytes32("seed"), &session, n, t, n_new, t_new).unwrap();
    assert_eq!(d.commitments().len(), n + n_new);
    assert_eq!(d.z().len(), t + t_new - 1);
    let r = verify_all(&d);
    for (p, s) in r.iter().enumerate() {
        if p < n {
            assert_eq!((s.segment, s.share.index() as usize), (Segment::Old, p));
        } else {
            assert_eq!((s.segment, s.share.index() as usize), (Segment::New, p - n));
        }
    }
    // a(0) = b(0): both committees reconstruct the same PRF.
    let old = segment_shares(&r, Segment::Old);
    let new = segment_shares(&r, Segment::New);
    assert_eq!(prf_of(&old, n, b"x"), prf_of(&new, n_new, b"x"));
}

#[test]
fn round_trip_single_4_2() {
    check_single_round_trip(4);
}

#[test]
fn round_trip_single_20_7() {
    check_single_round_trip(20);
}

#[test]
fn round_trip_dual_4_2_to_7_3() {
    check_dual_round_trip(4, 7);
}

#[test]
fn round_trip_dual_20_7_to_20_7() {
    check_dual_round_trip(20, 20);
}

#[test]
fn round_trip_dual_shrinking_and_overlapping_sizes() {
    check_dual_round_trip(13, 4);
    check_dual_round_trip(5, 5);
}

/// A fixed constant is what the committee then shares: with the test key as constant the
/// recipients' shares evaluate the key's PRF.
#[test]
fn fixed_constant_is_shared() {
    let (key, one) = deal_from_seed(b"vss fixed constant", 1, 1).unwrap();
    // With t = 1 the single share equals the key.
    let d = Dealing::single(&bytes32("seed"), &bytes32("s"), 7, 3, Some(&one[0])).unwrap();
    let shares = segment_shares(&verify_all(&d), Segment::Single);
    let x = b"fixed";
    assert_eq!(prf_of(&shares, 7, x), prf_direct(&key, &hash_input(x)));
}

#[test]
fn parameter_errors() {
    let s = bytes32("s");
    assert!(Dealing::single(&s, &s, 3, 1, None).is_err());
    assert!(Dealing::single(&s, &s, 21, 7, None).is_err());
    assert!(Dealing::single(&s, &s, 7, 2, None).is_err());
    assert!(Dealing::dual(&s, &s, 4, 2, 7, 2).is_err());
    let d = Dealing::single(&s, &s, 4, 2, None).unwrap();
    assert!(d.opening(4).is_err());
    assert!(d.plaintext(4).is_err());
    assert!(d.commit_args(&[[0; 32]; 3]).is_err());
}

struct Fixture {
    d: Dealing,
    p: VssParams,
    pos: usize,
}

impl Fixture {
    fn new(dual: bool) -> Self {
        let s = bytes32("tamper");
        let d = if dual {
            Dealing::dual(&bytes32("seed"), &s, 4, 2, 7, 3).unwrap()
        } else {
            Dealing::single(&bytes32("seed"), &s, 4, 2, None).unwrap()
        };
        let p = d.params();
        let pos = if dual { 6 } else { 2 };
        Fixture { d, p, pos }
    }

    fn verify(
        &self,
        commitments: &[[u8; 32]],
        z_hash: &[u8; 32],
        z: &[Vec<u64>],
        pos: usize,
        opening: &Opening,
    ) -> Result<ReceivedShare, Error> {
        verify_opening(
            self.d.session(),
            &self.p,
            commitments,
            z_hash,
            z,
            pos,
            opening,
        )
    }

    fn honest(&self) -> Opening {
        self.d.opening(self.pos).unwrap().clone()
    }
}

#[test]
fn tampering_is_rejected() {
    for dual in [false, true] {
        let f = Fixture::new(dual);
        let (c, zh, z) = (f.d.commitments().to_vec(), *f.d.z_hash(), f.d.z().to_vec());
        assert!(f.verify(&c, &zh, &z, f.pos, &f.honest()).is_ok());

        // Opening: any element (secret or mask) or the salt.
        for m in [0, 17, RANK - 1, RANK] {
            let mut o = f.honest();
            o.elements[m][5 * 3] ^= 1;
            assert_eq!(
                f.verify(&c, &zh, &z, f.pos, &o).unwrap_err(),
                Error::CommitmentMismatch
            );
        }
        let mut o = f.honest();
        o.salt[0] ^= 1;
        assert_eq!(
            f.verify(&c, &zh, &z, f.pos, &o).unwrap_err(),
            Error::CommitmentMismatch
        );
        // Another position's opening.
        let other = f.d.opening(f.pos - 1).unwrap();
        assert_eq!(
            f.verify(&c, &zh, &z, f.pos, other).unwrap_err(),
            Error::CommitmentMismatch
        );

        // z and z_hash.
        for l in 0..z.len() {
            let mut z2 = z.clone();
            z2[l][7] ^= 1 << 20;
            assert_eq!(
                f.verify(&c, &zh, &z2, f.pos, &f.honest()).unwrap_err(),
                Error::ZHashMismatch
            );
        }
        let mut zh2 = zh;
        zh2[31] ^= 1;
        assert_eq!(
            f.verify(&c, &zh2, &z, f.pos, &f.honest()).unwrap_err(),
            Error::ZHashMismatch
        );

        // Commitments: own one, or any other (which changes the challenge).
        let mut c2 = c.clone();
        c2[f.pos][0] ^= 1;
        assert_eq!(
            f.verify(&c2, &zh, &z, f.pos, &f.honest()).unwrap_err(),
            Error::CommitmentMismatch
        );
        for q in [0, f.p.num_positions() - 1] {
            let mut c2 = c.clone();
            c2[q][0] ^= 1;
            assert_eq!(
                f.verify(&c2, &zh, &z, f.pos, &f.honest()).unwrap_err(),
                Error::RelationMismatch
            );
        }

        // A dealer committing to an inconsistent opening fails the Π_LA relation.
        let mut bad = f.honest();
        bad.elements[0][0] = (bad.elements[0][0] + 1) % 1000;
        let mut c3 = c.clone();
        c3[f.pos] = commitment(f.d.session(), f.pos as u64, &bad).unwrap();
        assert_eq!(
            f.verify(&c3, &zh, &z, f.pos, &bad).unwrap_err(),
            Error::RelationMismatch
        );

        // Malformed inputs.
        let mut o = f.honest();
        o.elements[3][4] = u64::MAX;
        assert!(matches!(
            f.verify(&c, &zh, &z, f.pos, &o).unwrap_err(),
            Error::Malformed(_)
        ));
        let mut o = f.honest();
        o.elements.pop();
        assert!(matches!(
            f.verify(&c, &zh, &z, f.pos, &o).unwrap_err(),
            Error::Malformed(_)
        ));
        assert!(f.verify(&c, &zh, &z[1..], f.pos, &f.honest()).is_err());
        assert!(f.verify(&c[1..], &zh, &z, f.pos, &f.honest()).is_err());
        assert!(f
            .verify(&c, &zh, &z, f.p.num_positions(), &f.honest())
            .is_err());
    }
}

#[test]
fn plaintext_tampering_and_framing() {
    let f = Fixture::new(true);
    let (s, p, c, zh) = (*f.d.session(), f.p, f.d.commitments(), *f.d.z_hash());
    let pt = f.d.plaintext(f.pos).unwrap();
    assert!(verify_plaintext(&s, &p, c, &zh, f.pos, &pt).is_ok());

    // Decoding round trip.
    let dec = Plaintext::from_bytes(&pt).unwrap();
    assert_eq!((dec.session, dec.params, dec.position), (s, p, f.pos));
    assert_eq!(*dec.to_bytes().unwrap(), *pt);

    // Context mismatches.
    assert!(verify_plaintext(&s, &p, c, &zh, f.pos - 1, &pt).is_err());
    assert!(verify_plaintext(&bytes32("x"), &p, c, &zh, f.pos, &pt).is_err());
    let single = VssParams::single(4).unwrap();
    assert!(verify_plaintext(&s, &single, &c[..4], &zh, 2, &pt).is_err());

    // Framing.
    let mut b = pt.to_vec();
    b[0] = 2;
    assert_eq!(
        Plaintext::from_bytes(&b).unwrap_err(),
        Error::UnsupportedVersion(2)
    );
    let mut b = pt.to_vec();
    b.push(0);
    assert!(Plaintext::from_bytes(&b).is_err());
    assert!(Plaintext::from_bytes(&pt[..pt.len() - 1]).is_err());
    let mut b = pt.to_vec();
    b[1] = 0; // single mode with n', t' set
    assert!(Plaintext::from_bytes(&b).is_err());
    // Flipping a payload byte breaks the commitment or the z hash.
    for off in [200, pt.len() - 100] {
        let mut b = pt.to_vec();
        b[off] ^= 1;
        let e = verify_plaintext(&s, &p, c, &zh, f.pos, &b).unwrap_err();
        assert!(
            matches!(e, Error::CommitmentMismatch | Error::ZHashMismatch),
            "{e:?}"
        );
    }
}

/// The reveal path: `on_dealer_upload_z` / `on_dealer_reveal` arguments, and a recipient that
/// rebuilds its opening from the revealed chunks.
#[test]
fn reveal_and_upload_calls() {
    for dual in [false, true] {
        let f = Fixture::new(dual);
        let s = *f.d.session();
        let ups = f.d.z_upload_calls();
        let mut z = Vec::new();
        for (i, u) in ups.iter().enumerate() {
            assert_eq!(u.element_start as usize, i * MAX_ELEMENTS_PER_TX);
            assert!(!u.elements.is_empty() && u.elements.len() <= MAX_ELEMENTS_PER_TX);
            let a = u.bcs_args();
            assert_eq!(a.len(), 3);
            assert_eq!(a[0], s);
            assert_eq!(a[1], u.element_start.to_le_bytes());
            assert_eq!(a[2].len(), 1 + u.elements.len() * (2 + 8 * ELEMENT_LIMBS));
            assert_eq!(a[2][0] as usize, u.elements.len());
            assert_eq!(&a[2][1..3], &[0x80, 0x0a]);
            z.extend(u.elements.iter().cloned());
        }
        assert_eq!(z, f.d.z());

        let calls = f.d.reveal_calls(f.pos).unwrap();
        assert_eq!(calls.len(), OPENING_ELEMENTS.div_ceil(MAX_ELEMENTS_PER_TX));
        let mut elements = Vec::new();
        for (i, r) in calls.iter().enumerate() {
            assert_eq!(r.position as usize, f.pos);
            assert_eq!(r.element_start as usize, elements.len());
            let a = r.bcs_args();
            assert_eq!(a.len(), 5);
            assert_eq!(a[1], (f.pos as u64).to_le_bytes());
            if i == 0 {
                assert_eq!(a[3][0], 32);
                assert_eq!(&a[3][1..], &f.d.opening(f.pos).unwrap().salt);
            } else {
                assert_eq!(a[3], [0]);
            }
            elements.extend(r.elements.iter().cloned());
        }
        let opening = Opening {
            salt: calls[0].salt.clone().try_into().unwrap(),
            elements,
        };
        let r = verify_opening(
            &s,
            &f.p,
            f.d.commitments(),
            f.d.z_hash(),
            &z,
            f.pos,
            &opening,
        )
        .unwrap();
        let direct = verify_all(&f.d).swap_remove(f.pos);
        assert!(r.share.ct_eq(&direct.share));

        let args =
            f.d.commit_args(&vec![[7u8; 32]; f.p.num_positions()])
                .unwrap();
        assert_eq!(args.len(), 4);
        assert_eq!(args[1][0] as usize, f.p.num_positions());
        assert_eq!(&args[1][1..2], &[32]);
        assert_eq!(&args[1][2..34], &f.d.commitments()[0]);
        assert_eq!(args[3][0], 32);
        assert_eq!(&args[3][1..], f.d.z_hash());
    }
}

#[test]
fn xwing_eseeds_are_per_position_and_deterministic() {
    let f = Fixture::new(true);
    let e: Vec<_> = (0..f.p.num_positions())
        .map(|p| *f.d.xwing_eseed(p).unwrap())
        .collect();
    for i in 0..e.len() {
        for j in i + 1..e.len() {
            assert_ne!(e[i], e[j]);
        }
    }
    assert_eq!(*Fixture::new(true).d.xwing_eseed(3).unwrap(), e[3]);
    assert!(f.d.xwing_eseed(f.p.num_positions()).is_err());
}

/// Full pipeline: a single-mode dealing of the test key gives the old committee its shares
/// (as a DKG would), then t dual dealings → verified a_j(β_i), b_j(β_k) → ρ_i → y_i → decode →
/// s'_k. The new committee evaluates the same PRF.
fn vss_dkg_then_dkr(n: usize, n_new: usize) {
    let (t, t_new) = (threshold(n), threshold(n_new));
    let f = fault_bound(n);
    let (key, one) = deal_from_seed(format!("vss e2e {n}").as_bytes(), 1, 1).unwrap();
    let x = b"vss end to end";
    let expect = prf_direct(&key, &hash_input(x));

    let dkg = Dealing::single(
        &bytes32("dkg"),
        &bytes32("dkg session"),
        n,
        t,
        Some(&one[0]),
    )
    .unwrap();
    let old = segment_shares(&verify_all(&dkg), Segment::Single);
    assert_eq!(prf_of(&old, n, x), expect);

    // Q_ρ: n − f dual dealings (the fewest `pq_dkr` accepts), every position verified by its
    // holder.
    let dkr_session = bytes32("dkr session");
    let received: Vec<Vec<ReceivedShare>> = (0..n - f)
        .map(|j| {
            let session = bytes32(&format!("dual session {j}"));
            let d = Dealing::dual(
                &bytes32(&format!("dealer {j}")),
                &session,
                n,
                t,
                n_new,
                t_new,
            )
            .unwrap();
            verify_all(&d)
        })
        .collect();
    let y: Vec<Share> = (0..n)
        .map(|i| {
            let parts: Vec<&Share> = received.iter().map(|r| &r[i].share).collect();
            masked_opening(&aggregate(&parts).unwrap(), &old[i]).unwrap()
        })
        .collect();
    // f old holders go missing.
    let got = &y[f..];
    let mut digests = Vec::new();
    let new: Vec<Share> = (0..n_new)
        .map(|k| {
            let out = decode_masked_openings(got, n, t, f, &bytes32(&format!("pi {k}"))).unwrap();
            assert!(out.disagreeing.is_empty());
            digests.push(opening_digest(&dkr_session, &out.x));
            let parts: Vec<&Share> = received.iter().map(|r| &r[n + k].share).collect();
            assert_eq!(parts[0].index() as usize, k);
            assemble_new_share(&aggregate(&parts).unwrap(), &out.x)
        })
        .collect();
    assert!(digests.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(prf_of(&new, n_new, x), expect);
}

#[test]
fn vss_dkg_then_dkr_4_to_7() {
    vss_dkg_then_dkr(4, 7);
}

#[test]
fn vss_dkg_then_dkr_20_to_20() {
    vss_dkg_then_dkr(20, 20);
}

/// DKG proper: n − f dealers (the fewest `pq_dkg` accepts) with uniform constants;
/// s_k = Σ_{j∈Q} f_j(β_k) is a consistent sharing (every t-subset agrees, and f junk partials are
/// tolerated).
#[test]
fn dkg_from_single_dealings() {
    let n = 7;
    let t = threshold(n);
    let received: Vec<Vec<ReceivedShare>> = (0..n - fault_bound(n))
        .map(|j| {
            let d = Dealing::single(
                &bytes32(&format!("dkg dealer {j}")),
                &bytes32(&format!("pq_dkg vss {j}")),
                n,
                t,
                None,
            )
            .unwrap();
            verify_all(&d)
        })
        .collect();
    let shares: Vec<Share> = (0..n)
        .map(|k| {
            let parts: Vec<&Share> = received.iter().map(|r| &r[k].share).collect();
            aggregate(&parts).unwrap()
        })
        .collect();
    let v = prf_of(&shares, n, b"dkg");
    assert_eq!(prf_of(&shares[..t + fault_bound(n)], n, b"dkg"), v);
    assert_eq!(prf_of(&shares[n - t - fault_bound(n)..], n, b"dkg"), v);
}
