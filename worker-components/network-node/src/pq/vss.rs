// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The Π_LA VSS backend seen by the node plumbing.
//!
//! The flows (who deals what, encryption, transport, ACK, reveal path, share assembly) only need
//! the operations of [`VssBackend`]. [`PilviVss`] implements it with `pilvi::vss` (pilvi
//! SPEC.md §11), which reproduces `ace::pq_vss` / `ace::pq_rq` bit for bit (Move is normative).
//! The trait stays as a seam so the node does not depend on pilvi's types beyond `Share`.
//!
//! Conventions (wire-formats §11, pilvi SPEC.md §11):
//! - `params.session` is the `pq_vss` session address; positions are global (dual: old holder
//!   `i` is position `i`, new holder `k` is position `n + k`) and [`VssLayout::locate`] gives the
//!   committee-local evaluation index.
//! - [`VssBackend::deal`] is a deterministic function of `(params, dealing_seed)`, including
//!   the per-position X-Wing `eseed`, so a restarted dealer reproduces its ciphertexts.
//! - `Dealing::commitments[p]` is `c_p` exactly as the chain recomputes it on reveal, and
//!   `Dealing::z_hash` is the value posted in `on_dealer_commit`.
//! - [`VssBackend::verify`] and [`VssBackend::share_from_reveal`] return the secret vector at
//!   the position's point as a `pilvi::Share` whose index is the committee-local index (ready for
//!   `pilvi::aggregate`, `masked_opening`, `assemble_new_share`).
//! - `Dealing::z` and [`VssBackend::reveal`] are `pq_rq` coefficient-form elements (1280 limbs
//!   each) for `on_dealer_upload_z` / `on_dealer_reveal`.

use super::types::{Addr, VssLayout};
use anyhow::{anyhow, Result};
use zeroize::Zeroizing;

/// Number of R_q elements in one opening (49 secret + 1 mask).
pub const OPENING_ELEMENTS: usize = pilvi::vss::OPENING_ELEMENTS;
/// Limbs per `pq_rq` element.
pub const ELEMENT_LIMBS: usize = pilvi::vss::ELEMENT_LIMBS;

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
    /// carries the opening and z; pilvi SPEC.md §11.5).
    pub plaintexts: Vec<Zeroizing<Vec<u8>>>,
    /// Per global position: the 64-byte X-Wing `eseed` (pilvi SPEC.md §11.3).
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

/// `pilvi::vss`, the Π_LA hash-commitment VSS of `ace::pq_vss`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PilviVss;

fn pilvi_params(layout: &VssLayout) -> pilvi::vss::VssParams {
    match *layout {
        VssLayout::Single { n, t } => pilvi::vss::VssParams::Single { n, t },
        VssLayout::Dual { n_old, t_old, n_new, t_new } => {
            pilvi::vss::VssParams::Dual { n: n_old, t: t_old, n_new, t_new }
        }
    }
}

fn perr(e: pilvi::Error) -> anyhow::Error {
    anyhow!("pilvi::vss: {e}")
}

impl VssBackend for PilviVss {
    fn name(&self) -> &'static str {
        "pilvi::vss"
    }

    fn deal(&self, params: &VssParams, dealing_seed: &[u8; 32]) -> Result<Dealing> {
        let d = pilvi::vss::Dealing::deal(dealing_seed, &params.session, pilvi_params(&params.layout), None)
            .map_err(perr)?;
        let n = d.params().num_positions();
        let plaintexts = (0..n).map(|p| d.plaintext(p)).collect::<Result<Vec<_>, _>>().map_err(perr)?;
        let eseeds = (0..n).map(|p| d.xwing_eseed(p)).collect::<Result<Vec<_>, _>>().map_err(perr)?;
        Ok(Dealing {
            commitments: d.commitments().to_vec(),
            z: d.z().to_vec(),
            z_hash: *d.z_hash(),
            plaintexts,
            eseeds,
        })
    }

    fn verify(&self, params: &VssParams, position: usize, plaintext: &[u8], chain: &CommitView<'_>) -> Result<pilvi::Share> {
        pilvi::vss::verify_plaintext(
            &params.session,
            &pilvi_params(&params.layout),
            chain.commitments,
            chain.z_hash,
            position,
            plaintext,
        )
        .map(|r| r.share)
        .map_err(perr)
    }

    fn reveal(&self, _params: &VssParams, dealing: &Dealing, position: usize) -> Result<Reveal> {
        let pt = dealing
            .plaintexts
            .get(position)
            .ok_or_else(|| anyhow!("position {position} out of range"))?;
        let decoded = pilvi::vss::Plaintext::from_bytes(pt).map_err(perr)?;
        Ok(Reveal { salt: decoded.opening.salt, elements: decoded.opening.elements.clone() })
    }

    fn share_from_reveal(
        &self,
        params: &VssParams,
        position: usize,
        reveal: &Reveal,
        z: &[Vec<u64>],
        chain: &CommitView<'_>,
    ) -> Result<pilvi::Share> {
        let opening = pilvi::vss::Opening { salt: reveal.salt, elements: reveal.elements.clone() };
        pilvi::vss::verify_opening(
            &params.session,
            &pilvi_params(&params.layout),
            chain.commitments,
            chain.z_hash,
            z,
            position,
            &opening,
        )
        .map(|r| r.share)
        .map_err(perr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pilvi_deal_verify_reveal_round_trip() {
        let params = VssParams {
            session: [3u8; 32],
            layout: VssLayout::Dual { n_old: 4, t_old: 2, n_new: 7, t_new: 3 },
        };
        let d = PilviVss.deal(&params, &[1u8; 32]).unwrap();
        assert_eq!(d.commitments.len(), 11);
        assert_eq!(d.z.len(), 4); // t + t' - 1
        let d2 = PilviVss.deal(&params, &[1u8; 32]).unwrap();
        assert_eq!(d.commitments, d2.commitments);
        assert_eq!(d.z_hash, d2.z_hash);
        assert_eq!(*d.eseeds[5], *d2.eseeds[5]);
        assert_ne!(*d.eseeds[5], *d.eseeds[6]);
        let view = CommitView { commitments: &d.commitments, z_hash: &d.z_hash };
        for p in [0usize, 3, 4, 10] {
            let s = PilviVss.verify(&params, p, &d.plaintexts[p], &view).unwrap();
            assert_eq!(s.index(), params.layout.locate(p).unwrap().1);
            let r = PilviVss.reveal(&params, &d, p).unwrap();
            assert_eq!(r.elements.len(), OPENING_ELEMENTS);
            assert!(r.elements.iter().all(|e| e.len() == ELEMENT_LIMBS));
            assert!(PilviVss.share_from_reveal(&params, p, &r, &d.z, &view).unwrap().ct_eq(&s));
        }
        // Wrong position, tampered plaintext, tampered commitment, wrong z.
        assert!(PilviVss.verify(&params, 1, &d.plaintexts[0], &view).is_err());
        let mut bad = d.plaintexts[0].to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(PilviVss.verify(&params, 0, &bad, &view).is_err());
        let mut cs = d.commitments.clone();
        cs[7][0] ^= 1;
        let tampered = CommitView { commitments: &cs, z_hash: &d.z_hash };
        assert!(PilviVss.verify(&params, 0, &d.plaintexts[0], &tampered).is_err());
        let r = PilviVss.reveal(&params, &d, 2).unwrap();
        let mut z = d.z.clone();
        z[1][0] ^= 1;
        assert!(PilviVss.share_from_reveal(&params, 2, &r, &z, &view).is_err());
    }

    #[test]
    fn layout_mapping_matches_pilvi() {
        for (n, n_new) in [(4usize, 7usize), (7, 4), (20, 20)] {
            let ours = VssLayout::Dual {
                n_old: n,
                t_old: super::super::types::threshold(n),
                n_new,
                t_new: super::super::types::threshold(n_new),
            };
            let theirs = pilvi::vss::VssParams::dual(n, n_new).unwrap();
            assert_eq!(pilvi_params(&ours), theirs);
            assert_eq!(ours.z_len(), theirs.z_len());
            assert_eq!(ours.positions(), theirs.num_positions());
            for p in 0..ours.positions() {
                let (seg, idx) = ours.locate(p).unwrap();
                let (pseg, pidx) = theirs.locate(p).unwrap();
                assert_eq!(idx, pidx);
                assert_eq!(format!("{seg:?}"), format!("{pseg:?}"));
            }
        }
    }
}
