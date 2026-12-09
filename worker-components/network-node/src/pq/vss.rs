// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The Π_LA VSS backend seen by the node plumbing.
//!
//! The flows (who deals what, encryption, transport, ACK, reveal path, share assembly) only need
//! the operations of [`VssBackend`]. The real implementation is `pilvi::vss` (in progress on
//! `pq-pilvi-core`); until it lands, [`FakeVss`] implements the same trait for tests. It shares
//! the **real pilvi polynomial math** (seeded `DualPolynomial`, so DKG sums and DKR
//! mask-and-open run on genuine pilvi shares) but replaces the Π_LA commitments, `z`, the
//! relation check and the coefficient-form reveal encoding with hash placeholders. It verifies
//! nothing a malicious dealer could not forge and must never run in production.
//!
//! Conventions every backend must follow (wire-formats §11):
//! - `params.session` is the `pq_vss` session address; positions are global (dual: old segment
//!   first) and [`VssLayout::locate`] gives the committee-local evaluation index.
//! - [`VssBackend::deal`] is a deterministic function of `(params, dealing_seed)`.
//! - `Dealing::commitments[p]` is `c_p` exactly as the chain recomputes it on reveal, and
//!   `Dealing::z_hash` is the value posted in `on_dealer_commit`.
//! - [`VssBackend::verify`] returns the secret vector evaluated at the position's point as a
//!   `pilvi::Share` whose index is the committee-local index.
//! - `Dealing::z` and [`VssBackend::reveal`] are `pq_rq` coefficient-form elements (1280 limbs
//!   each) for `on_dealer_upload_z` / `on_dealer_reveal`.

use super::types::{Addr, VssLayout};
use anyhow::Result;
use zeroize::Zeroizing;

/// Number of R_q elements in one opening (49 secret + 1 mask).
pub const OPENING_ELEMENTS: usize = 50;
/// Limbs per `pq_rq` element.
pub const ELEMENT_LIMBS: usize = 1280;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VssParams {
    pub session: Addr,
    pub layout: VssLayout,
}

/// Everything a dealer produces for one session. Deterministic in the dealing seed.
pub struct Dealing {
    /// `c_p` for every global position.
    pub commitments: Vec<[u8; 32]>,
    /// The public Π_LA polynomial z (`pq_rq` elements, z_len of them), for the reveal path.
    pub z: Vec<Vec<u64>>,
    /// Posted on chain in `on_dealer_commit`.
    pub z_hash: [u8; 32],
    /// Per global position: the plaintext to X-Wing-encrypt to that position's holder (it
    /// carries the opening and z).
    pub plaintexts: Vec<Zeroizing<Vec<u8>>>,
    /// Per global position: the 64-byte X-Wing `eseed` (derandomized encryption, so a restarted
    /// dealer reproduces the ciphertexts whose digests are on chain).
    pub eseeds: Vec<Zeroizing<[u8; 64]>>,
}

/// The on-chain commit data a recipient verifies against.
pub struct CommitView<'a> {
    pub commitments: &'a [[u8; 32]],
    pub z_hash: &'a [u8; 32],
}

/// One opening in the on-chain reveal form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reveal {
    pub salt: [u8; 32],
    /// `OPENING_ELEMENTS` elements of `ELEMENT_LIMBS` limbs.
    pub elements: Vec<Vec<u64>>,
}

/// Π_LA dealing / verification / reveal encoding. See module docs for the conventions.
pub trait VssBackend: Send + Sync + 'static {
    /// Short name for logs.
    fn name(&self) -> &'static str;

    /// Sample the sharing polynomial(s) from `dealing_seed`, commit and prove.
    fn deal(&self, params: &VssParams, dealing_seed: &[u8; 32]) -> Result<Dealing>;

    /// Recipient check of one decrypted plaintext against the on-chain commit data (z against
    /// `z_hash`, the opening against `c_p`, the relation at the position's point). Returns the
    /// share at the position's evaluation point; its index is the committee-local index.
    fn verify(&self, params: &VssParams, position: usize, plaintext: &[u8], chain: &CommitView<'_>) -> Result<pilvi::Share>;

    /// The opening of `position` in reveal form for `on_dealer_reveal`.
    fn reveal(&self, params: &VssParams, dealing: &Dealing, position: usize) -> Result<Reveal>;

    /// A recipient's share from an opening the chain revealed and verified
    /// (`reveal_verified[p]`), with z as uploaded on chain.
    fn share_from_reveal(
        &self,
        params: &VssParams,
        position: usize,
        reveal: &Reveal,
        z: &[Vec<u64>],
        chain: &CommitView<'_>,
    ) -> Result<pilvi::Share>;
}

/// Test-only stand-in for `pilvi::vss`. See module docs: **no security**.
#[cfg(test)]
#[derive(Default)]
pub struct FakeVss;

#[cfg(test)]
mod fake {
    use super::*;
    use crate::pq::types::Segment;
    use anyhow::{anyhow, bail};
    use sha3::{Digest, Sha3_256};

    fn h(parts: &[&[u8]]) -> [u8; 32] {
        let mut d = Sha3_256::new();
        for p in parts {
            d.update(p);
        }
        d.finalize().into()
    }

    fn polynomial(layout: &VssLayout, seed: &[u8; 32]) -> Result<pilvi::DualPolynomial> {
        let (t, t2) = match *layout {
            VssLayout::Single { t, .. } => (t, 1),
            VssLayout::Dual { t_old, t_new, .. } => (t_old, t_new),
        };
        pilvi::DualPolynomial::from_seed(seed, t, t2).map_err(|e| anyhow!("pilvi: {e}"))
    }

    fn commitment(session: &Addr, p: usize, salt: &[u8], share_bytes: &[u8]) -> [u8; 32] {
        h(&[b"FAKE-PQVSS/commit", session, &(p as u64).to_le_bytes(), salt, &h(&[share_bytes])])
    }

    fn z_hash_of(session: &Addr, z: &[Vec<u64>]) -> [u8; 32] {
        let mut d = Sha3_256::new();
        d.update(b"FAKE-PQVSS/z-hash");
        d.update(session);
        for e in z {
            for l in e {
                d.update(l.to_le_bytes());
            }
        }
        d.finalize().into()
    }

    fn eval(poly: &pilvi::DualPolynomial, seg: Segment, idx: u8) -> Result<pilvi::Share> {
        match seg {
            Segment::Single | Segment::Old => poly.eval_old(idx),
            Segment::New => poly.eval_new(idx),
        }
        .map_err(|e| anyhow!("pilvi: {e}"))
    }

    /// Pack bytes into OPENING_ELEMENTS × ELEMENT_LIMBS u64 limbs (length-prefixed).
    fn pack(bytes: &[u8]) -> Result<Vec<Vec<u64>>> {
        let mut words = vec![bytes.len() as u64];
        for chunk in bytes.chunks(8) {
            let mut w = [0u8; 8];
            w[..chunk.len()].copy_from_slice(chunk);
            words.push(u64::from_le_bytes(w));
        }
        if words.len() > OPENING_ELEMENTS * ELEMENT_LIMBS {
            bail!("fake reveal: opening too large");
        }
        words.resize(OPENING_ELEMENTS * ELEMENT_LIMBS, 0);
        Ok(words.chunks(ELEMENT_LIMBS).map(|c| c.to_vec()).collect())
    }

    fn unpack(elements: &[Vec<u64>]) -> Result<Vec<u8>> {
        let words: Vec<u64> = elements.iter().flatten().copied().collect();
        let len = *words.first().ok_or_else(|| anyhow!("fake reveal: empty"))? as usize;
        let mut out = Vec::with_capacity(len + 8);
        for w in &words[1..] {
            out.extend_from_slice(&w.to_le_bytes());
            if out.len() >= len {
                break;
            }
        }
        if out.len() < len {
            bail!("fake reveal: truncated");
        }
        out.truncate(len);
        Ok(out)
    }

    /// Fake plaintext: salt (32) ‖ pilvi share wire bytes.
    fn check(params: &VssParams, position: usize, salt: &[u8], share_bytes: &[u8], chain: &CommitView<'_>) -> Result<pilvi::Share> {
        let (_, idx) = params
            .layout
            .locate(position)
            .ok_or_else(|| anyhow!("position {position} out of range"))?;
        let c = chain
            .commitments
            .get(position)
            .ok_or_else(|| anyhow!("no commitment for position {position}"))?;
        if commitment(&params.session, position, salt, share_bytes) != *c {
            bail!("opening does not match commitment c_{position}");
        }
        let share = pilvi::deserialize_share(share_bytes).map_err(|e| anyhow!("pilvi: {e}"))?;
        if share.index() != idx {
            bail!("opening index {} != expected {idx}", share.index());
        }
        Ok(share)
    }

    impl VssBackend for FakeVss {
        fn name(&self) -> &'static str {
            "fake (TEST ONLY: no Π_LA)"
        }

        fn deal(&self, params: &VssParams, dealing_seed: &[u8; 32]) -> Result<Dealing> {
            let poly = polynomial(&params.layout, dealing_seed)?;
            let n = params.layout.positions();
            let mut commitments = Vec::with_capacity(n);
            let mut plaintexts = Vec::with_capacity(n);
            let mut eseeds = Vec::with_capacity(n);
            for p in 0..n {
                let (seg, idx) = params.layout.locate(p).expect("p < positions");
                let share = pilvi::serialize_share(&eval(&poly, seg, idx)?);
                let salt = h(&[b"FAKE-PQVSS/salt", dealing_seed, &(p as u64).to_le_bytes()]);
                commitments.push(commitment(&params.session, p, &salt, &share));
                let mut o = Zeroizing::new(Vec::with_capacity(32 + share.len()));
                o.extend_from_slice(&salt);
                o.extend_from_slice(&share);
                plaintexts.push(o);
                let mut e = Zeroizing::new([0u8; 64]);
                e[..32].copy_from_slice(&h(&[b"FAKE-PQVSS/eseed0", dealing_seed, &(p as u64).to_le_bytes()]));
                e[32..].copy_from_slice(&h(&[b"FAKE-PQVSS/eseed1", dealing_seed, &(p as u64).to_le_bytes()]));
                eseeds.push(e);
            }
            let z: Vec<Vec<u64>> = (0..params.layout.z_len())
                .map(|l| {
                    let d = h(&[b"FAKE-PQVSS/z", dealing_seed, &(l as u64).to_le_bytes()]);
                    let mut e = vec![0u64; ELEMENT_LIMBS];
                    e[0] = u64::from_le_bytes(d[..8].try_into().unwrap()) >> 8;
                    e
                })
                .collect();
            let z_hash = z_hash_of(&params.session, &z);
            Ok(Dealing { commitments, z, z_hash, plaintexts, eseeds })
        }

        fn verify(&self, params: &VssParams, position: usize, plaintext: &[u8], chain: &CommitView<'_>) -> Result<pilvi::Share> {
            if plaintext.len() < 32 {
                bail!("opening too short");
            }
            let (salt, share_bytes) = plaintext.split_at(32);
            check(params, position, salt, share_bytes, chain)
        }

        fn reveal(&self, _params: &VssParams, dealing: &Dealing, position: usize) -> Result<Reveal> {
            let o = dealing
                .plaintexts
                .get(position)
                .ok_or_else(|| anyhow!("position {position} out of range"))?;
            let salt: [u8; 32] = o[..32].try_into().unwrap();
            Ok(Reveal { salt, elements: pack(&o[32..])? })
        }

        fn share_from_reveal(
            &self,
            params: &VssParams,
            position: usize,
            reveal: &Reveal,
            z: &[Vec<u64>],
            chain: &CommitView<'_>,
        ) -> Result<pilvi::Share> {
            if z_hash_of(&params.session, z) != *chain.z_hash {
                bail!("z does not match z_hash");
            }
            let bytes = Zeroizing::new(unpack(&reveal.elements)?);
            check(params, position, &reveal.salt, &bytes, chain)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn fake_deal_verify_reveal_round_trip() {
            let params = VssParams {
                session: [3u8; 32],
                layout: VssLayout::Dual { n_old: 4, t_old: 2, n_new: 5, t_new: 2 },
            };
            let d = FakeVss.deal(&params, &[1u8; 32]).unwrap();
            assert_eq!(d.commitments.len(), 9);
            let d2 = FakeVss.deal(&params, &[1u8; 32]).unwrap();
            assert_eq!(d.commitments, d2.commitments);
            assert_eq!(d.z_hash, d2.z_hash);
            let view = CommitView { commitments: &d.commitments, z_hash: &d.z_hash };
            for p in [0usize, 3, 4, 8] {
                let s = FakeVss.verify(&params, p, &d.plaintexts[p], &view).unwrap();
                assert_eq!(s.index(), params.layout.locate(p).unwrap().1);
                let r = FakeVss.reveal(&params, &d, p).unwrap();
                assert_eq!(r.elements.len(), OPENING_ELEMENTS);
                assert!(r.elements.iter().all(|e| e.len() == ELEMENT_LIMBS));
                assert!(FakeVss.share_from_reveal(&params, p, &r, &d.z, &view).unwrap().ct_eq(&s));
            }
            assert!(FakeVss.verify(&params, 1, &d.plaintexts[0], &view).is_err());
            let mut bad = d.plaintexts[0].to_vec();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(FakeVss.verify(&params, 0, &bad, &view).is_err());
            assert_eq!(d.z.len(), 3);
        }
    }
}
