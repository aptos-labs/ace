// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Shared types and utilities of the ACE node (`network-node`) and the Rust SDK's tests: the
//! Aptos REST client and transaction submission, the PKE schemes, BLS12-381 VSS types and crypto.

pub mod aptos;
pub mod crypto;
pub mod group;
pub mod pke;
pub mod pke_hpke_x25519_chacha20poly1305;
pub mod pke_xwing;
pub mod session;
pub mod share_reconstruction;
pub mod sig;
pub mod sigma_dlog_linear;
pub mod vss_types;

pub use aptos::{AptosRpc, SubsessionKind, TxnArg, VersionedView};
pub use session::Session;
pub use share_reconstruction::reconstruct_share;

/// Aptos account address from Ed25519 verifying key (same as `worker-rs` / TS-sdk single-key accounts).
pub fn compute_account_address(vk: &ed25519_dalek::VerifyingKey) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(vk.as_bytes());
    hasher.update([0x00u8]);
    hasher.finalize().into()
}

/// `0x` + lowercase hex, 32-byte Aptos address.
pub fn account_address_hex(vk: &ed25519_dalek::VerifyingKey) -> String {
    format!("0x{}", hex::encode(compute_account_address(vk))).to_lowercase()
}

pub fn parse_ed25519_signing_key_hex(hex_str: &str) -> anyhow::Result<ed25519_dalek::SigningKey> {
    let raw = hex_str.trim().trim_start_matches("0x");
    let bytes: [u8; 32] = hex::decode(raw)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("private key must be exactly 32 bytes"))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&bytes))
}

/// Normalize an Aptos address to canonical `0x` + 64 lowercase hex chars.
/// Pads short addresses (e.g. `0x16f8...` with 63 hex digits) to full length.
pub fn normalize_account_addr(s: &str) -> String {
    let t = s.trim().to_lowercase();
    let hex = t.strip_prefix("0x").unwrap_or(&t);
    format!("0x{:0>64}", hex)
}

/// Returns true for one rotating committee slot per `poll_interval_secs`, the caller's own
/// polling period.
///
/// Maintenance clients use this to avoid every worker submitting the same no-op touch
/// transaction while an on-chain session is waiting on sub-sessions. The slot is derived from
/// the number of `poll_interval_secs`-sized ticks since the Unix epoch, not from the raw
/// wall-clock second: a caller samples roughly once per `poll_interval_secs`, and indexing by
/// the raw second instead would advance the observed residue by `poll_interval_secs` each
/// sample, visiting only `n / gcd(poll_interval_secs, n)` of the `n` slots. For `n` a multiple
/// of the poll interval (e.g. `n` a multiple of 5 and a 5-second poll), that collapses to a
/// single slot forever, so one offline node can halt the whole rotation.
pub fn should_submit_rotating_touch(my_idx: usize, n: usize, poll_interval_secs: u64) -> bool {
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    rotating_touch_slot_for_second(my_idx, n, now_secs, poll_interval_secs)
}

pub fn rotating_touch_slot_for_second(my_idx: usize, n: usize, unix_secs: u64, poll_interval_secs: u64) -> bool {
    let tick = unix_secs / poll_interval_secs.max(1);
    n == 0 || (my_idx < n && (n == 1 || tick % (n as u64) == my_idx as u64))
}

#[cfg(test)]
mod tests {
    use super::rotating_touch_slot_for_second;

    /// Sampling once per `poll_interval_secs`, every slot still gets its turn once per full
    /// rotation, for every (committee size, poll interval) pair the node uses in practice.
    #[test]
    fn rotating_touch_slot_covers_every_node_at_any_poll_interval() {
        for n in 2..=20 {
            for poll_interval_secs in [2, 5] {
                let mut seen = vec![false; n];
                for tick in 0..n {
                    let unix_secs = tick as u64 * poll_interval_secs;
                    let selected: Vec<usize> =
                        (0..n).filter(|idx| rotating_touch_slot_for_second(*idx, n, unix_secs, poll_interval_secs)).collect();
                    assert_eq!(selected.len(), 1, "n={n} poll_interval_secs={poll_interval_secs} tick={tick}");
                    seen[selected[0]] = true;
                }
                assert!(seen.iter().all(|s| *s), "n={n} poll_interval_secs={poll_interval_secs} did not cover every slot: {seen:?}");
            }
        }
    }

    #[test]
    fn rotating_touch_slot_handles_empty_or_singleton_committees() {
        assert!(rotating_touch_slot_for_second(0, 0, 42, 5));
        assert!(rotating_touch_slot_for_second(0, 1, 42, 5));
        assert!(!rotating_touch_slot_for_second(1, 1, 42, 5));
    }
}
