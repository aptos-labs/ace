// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Shared PQ types: addresses, committee parameters, VSS position layouts.

use anyhow::{anyhow, Result};

/// A 32-byte Aptos address (raw bytes = its BCS).
pub type Addr = [u8; 32];

/// `0x` + 64 lowercase hex digits (the normalized form used everywhere in the worker).
pub fn addr_hex(a: &Addr) -> String {
    format!("0x{}", hex::encode(a))
}

/// Parse a `0x`-optional, possibly short hex address.
pub fn parse_addr(s: &str) -> Result<Addr> {
    let h = s.trim().trim_start_matches("0x");
    if h.is_empty() || h.len() > 64 {
        return Err(anyhow!("invalid address {s:?}"));
    }
    let padded = format!("{h:0>64}");
    let v = hex::decode(&padded).map_err(|e| anyhow!("invalid address {s:?}: {e}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

/// f = ⌊(n−1)/3⌋ (protocols.md §3.5).
pub fn fault_bound(n: usize) -> usize {
    n.saturating_sub(1) / 3
}

/// t = f + 1 (protocols.md §3.5).
pub fn threshold(n: usize) -> usize {
    fault_bound(n) + 1
}

/// Which committee a VSS position belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Segment {
    /// Single-mode session (`pq_dkg`).
    Single,
    /// Old-committee segment of a dual session (`pq_dkr`).
    Old,
    /// New-committee segment of a dual session.
    New,
}

/// Position layout of a `pq_vss` session (wire-formats §5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VssLayout {
    Single { n: usize, t: usize },
    Dual { n_old: usize, t_old: usize, n_new: usize, t_new: usize },
}

impl VssLayout {
    /// Total number of global positions.
    pub fn positions(&self) -> usize {
        match *self {
            VssLayout::Single { n, .. } => n,
            VssLayout::Dual { n_old, n_new, .. } => n_old + n_new,
        }
    }

    /// Number of R_q elements in z: t (single) or t + t' − 1 (dual).
    pub fn z_len(&self) -> usize {
        match *self {
            VssLayout::Single { t, .. } => t,
            VssLayout::Dual { t_old, t_new, .. } => t_old + t_new - 1,
        }
    }

    /// Segment and committee-local index (= evaluation point index β_i) of global position `p`.
    pub fn locate(&self, p: usize) -> Option<(Segment, u8)> {
        match *self {
            VssLayout::Single { n, .. } if p < n => Some((Segment::Single, p as u8)),
            VssLayout::Dual { n_old, .. } if p < n_old => Some((Segment::Old, p as u8)),
            VssLayout::Dual { n_old, n_new, .. } if p < n_old + n_new => {
                Some((Segment::New, (p - n_old) as u8))
            }
            _ => None,
        }
    }

    /// Whether the reveal path may open given these per-position ACK flags: at most f
    /// non-ACKers (per segment in a dual session), mirroring `pq_vss::open_reveal_phase`.
    pub fn reveal_allowed(&self, acks: &[bool]) -> bool {
        let missing = |from: usize, to: usize| acks[from..to].iter().filter(|a| !**a).count();
        match *self {
            VssLayout::Single { n, .. } => acks.len() == n && missing(0, n) <= fault_bound(n),
            VssLayout::Dual { n_old, n_new, .. } => {
                acks.len() == n_old + n_new
                    && missing(0, n_old) <= fault_bound(n_old)
                    && missing(n_old, n_old + n_new) <= fault_bound(n_new)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addr_round_trip() {
        let a = parse_addr("0x1").unwrap();
        assert_eq!(a[31], 1);
        assert_eq!(addr_hex(&a), format!("0x{}1", "0".repeat(63)));
        assert_eq!(parse_addr(&addr_hex(&a)).unwrap(), a);
        assert!(parse_addr("").is_err());
        assert!(parse_addr("0xzz").is_err());
    }

    #[test]
    fn layouts() {
        let s = VssLayout::Single { n: 4, t: 2 };
        assert_eq!(s.positions(), 4);
        assert_eq!(s.z_len(), 2);
        assert_eq!(s.locate(3), Some((Segment::Single, 3)));
        assert_eq!(s.locate(4), None);
        assert!(s.reveal_allowed(&[true, true, true, false]));
        assert!(!s.reveal_allowed(&[true, true, false, false]));

        let d = VssLayout::Dual { n_old: 4, t_old: 2, n_new: 7, t_new: 3 };
        assert_eq!(d.positions(), 11);
        assert_eq!(d.z_len(), 4);
        assert_eq!(d.locate(3), Some((Segment::Old, 3)));
        assert_eq!(d.locate(4), Some((Segment::New, 0)));
        assert_eq!(d.locate(10), Some((Segment::New, 6)));
        assert_eq!(d.locate(11), None);
        let mut acks = vec![true; 11];
        acks[0] = false;
        acks[4] = false;
        acks[5] = false;
        assert!(d.reveal_allowed(&acks)); // 1 ≤ f=1 old, 2 ≤ f'=2 new
        acks[1] = false;
        assert!(!d.reveal_allowed(&acks));
    }

    #[test]
    fn threshold_policy_matches_pilvi() {
        for n in 4..=20 {
            assert_eq!(threshold(n), pilvi::threshold(n));
            assert_eq!(fault_bound(n), pilvi::fault_bound(n));
        }
    }
}
