// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Secrets provider abstraction for the three deployment modes.
//!
//! * `Monolith` / `Maintainer` use [`SecretsProvider::Local`], reading directly
//!   from the in-process share map that the URH / state-polling loop populates.
//! * `Handler` uses [`SecretsProvider::Remote`], which polls a peer
//!   maintainer's `/secrets` endpoint and caches the snapshot for 1 second
//!   (singleflight via the RwLock's write lock — stale callers serialize on
//!   it and re-check after acquiring).
//!
//! The PKE decryption key is **not** carried in the snapshot — both maintainer
//! and handler receive it via CLI flag. That avoids transmitting a long-lived
//! identity secret across processes; the snapshot only carries per-epoch
//! material.
//!
//! **PQ epoch keys.** With a state store, the snapshot also carries this
//! worker's per-epoch X-Wing decryption keys (proposal §8.2–§8.3): the key of
//! the current epoch's label (`network::pq_key_labels().current`), which is the
//! request-envelope key, and the previous label's key while it is still in the
//! buffer window. They are per-epoch material like the shares, so this channel
//! must stay private and authenticated. Old handlers ignore the field; new
//! handlers read an absent field as "none".
//!
//! No "in committee" flag: an empty `shares` map means "can't serve" whether
//! that's because the node is genuinely not in the committee or because URH
//! reconstruction hasn't completed yet. The handler's lookup-miss path returns
//! NotFound in both cases, which is the right answer for both.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use vss_common::pke_xwing;

/// JSON wire format returned by the maintainer's `GET /secrets`.
///
/// Modeled as a tagged enum even though there's only one variant today —
/// it lets us evolve the shape (add fields, change structure, retire old
/// variants) without breaking handlers on a different release. Cheap
/// forward-compat insurance, mirrors the `WorkerRequest` pattern
/// on the request side.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "schema")]
pub enum SecretsSnapshotWire {
    #[serde(rename = "v1")]
    V1 {
        shares: Vec<ShareWire>,
        /// PQ per-epoch X-Wing decryption keys (absent = none).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pq_epoch_keys: Vec<PqEpochKeyWire>,
    },
}

/// One per-epoch X-Wing decryption key, identified by its `pq_share_key` label.
#[derive(Serialize, Deserialize, Clone)]
pub struct PqEpochKeyWire {
    pub label: u64,
    /// The 32-byte X-Wing decapsulation key, `0x`-prefixed hex.
    pub xwing_dk_hex: String,
}

impl std::fmt::Debug for PqEpochKeyWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqEpochKeyWire").field("label", &self.label).finish_non_exhaustive()
    }
}

/// Per-(keypair, epoch) share with its evaluation point and originating group
/// scheme baked in.
///
/// `eval_point` is captured **at the time the URH task registered the share**,
/// so stale-buffer-window entries served after a committee change use the
/// right value for the epoch they belong to.
///
/// `group_scheme` is the underlying VSS group (e.g. BLS12381G1). The handler
/// validates it against the requested primitive's implementation group.
///
/// `expected_usage` is the on-chain ACE primitive usage mask. Handlers must
/// check it before deriving either IBE or VRF shares.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ShareWire {
    pub keypair_id: String,
    pub epoch: u64,
    pub eval_point: u64,
    /// 32-byte BLS scalar (little-endian), `0x`-prefixed hex.
    pub scalar_le32_hex: String,
    pub group_scheme: u8,
    pub expected_usage: u64,
    pub note: String,
}

/// Parsed, in-memory form of a snapshot.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub entries: Arc<HashMap<(String, u64), ShareEntry>>,
    /// PQ per-epoch X-Wing decryption keys by `pq_share_key` label.
    pub pq_epoch_keys: Arc<HashMap<u64, pke_xwing::DecryptionKey>>,
}

#[derive(Clone, Debug)]
pub struct ShareEntry {
    pub scalar_le32: [u8; 32],
    pub group_scheme: u8,
    pub expected_usage: u64,
    pub eval_point: u64,
    pub note: String,
}

impl Snapshot {
    pub fn lookup(&self, keypair_id: &str, epoch: u64) -> Option<ShareEntry> {
        // `HashMap<(String, u64), _>::get` needs an owned key here — there's
        // no `Borrow<(String, u64)>` impl for `(&str, u64)`.
        self.entries.get(&(keypair_id.to_string(), epoch)).cloned()
    }

    /// This worker's PQ X-Wing decryption key registered under `label` (the request path
    /// looks up `network::pq_key_labels().current`, or the label a request names).
    pub fn pq_epoch_dk(&self, label: u64) -> Option<&pke_xwing::DecryptionKey> {
        self.pq_epoch_keys.get(&label)
    }
}

// ── Local provider (monolith + maintainer) ───────────────────────────────────

/// Live view of the maintainer's in-process state. Cheap clone per request;
/// the map is small (typically <10 entries).
#[derive(Clone)]
pub struct LocalSecrets {
    pub shares: Arc<RwLock<HashMap<(String, u64), ShareEntry>>>,
    /// PQ per-epoch X-Wing decryption keys by label, refreshed by the maintainer loop from the
    /// state store. Empty without a state store.
    pub pq_epoch_keys: Arc<RwLock<HashMap<u64, pke_xwing::DecryptionKey>>>,
}

impl LocalSecrets {
    pub fn new(shares: Arc<RwLock<HashMap<(String, u64), ShareEntry>>>) -> Self {
        LocalSecrets { shares, pq_epoch_keys: Arc::new(RwLock::new(HashMap::new())) }
    }

    pub async fn snapshot(&self) -> Snapshot {
        Snapshot {
            entries: Arc::new(self.shares.read().await.clone()),
            pq_epoch_keys: Arc::new(self.pq_epoch_keys.read().await.clone()),
        }
    }

    pub async fn snapshot_wire(&self) -> SecretsSnapshotWire {
        let entries = self.shares.read().await;
        let mut shares: Vec<ShareWire> = entries
            .iter()
            .map(|((kp, epoch), e)| ShareWire {
                keypair_id: kp.clone(),
                epoch: *epoch,
                eval_point: e.eval_point,
                scalar_le32_hex: format!("0x{}", hex::encode(e.scalar_le32)),
                group_scheme: e.group_scheme,
                expected_usage: e.expected_usage,
                note: e.note.clone(),
            })
            .collect();
        shares.sort_by_key(|s| (s.epoch, s.keypair_id.clone()));
        drop(entries);
        let mut pq_epoch_keys: Vec<PqEpochKeyWire> = self
            .pq_epoch_keys
            .read()
            .await
            .iter()
            .map(|(label, dk)| PqEpochKeyWire { label: *label, xwing_dk_hex: format!("0x{}", hex::encode(&dk.sk)) })
            .collect();
        pq_epoch_keys.sort_by_key(|k| k.label);
        SecretsSnapshotWire::V1 { shares, pq_epoch_keys }
    }
}

// ── Remote provider (handler) ────────────────────────────────────────────────

/// Singleflight 1-second TTL cache over `GET {maintainer_url}`.
///
/// Single `RwLock` covers both fast-path reads (cache fresh ⇒ `read()` and
/// return) and the singleflight gate (cache stale ⇒ acquire `write()`,
/// re-check, fetch). The "re-check after acquiring write" is necessary
/// because while we waited for the write lock, another task may have already
/// done the fetch — re-checking the timestamp short-circuits the redundant
/// fetch.
pub struct RemoteSecrets {
    maintainer_url: String,
    client: reqwest::Client,
    state: RwLock<Option<(Arc<Snapshot>, Instant)>>,
    ttl: Duration,
}

impl RemoteSecrets {
    pub fn new(maintainer_url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("build reqwest client for RemoteSecrets");
        Self {
            maintainer_url,
            client,
            state: RwLock::new(None),
            ttl: Duration::from_secs(1),
        }
    }

    pub async fn snapshot(&self) -> Result<Arc<Snapshot>> {
        // Fast path: cache fresh ⇒ return immediately under a read lock.
        if let Some((snap, at)) = self.state.read().await.as_ref() {
            if at.elapsed() < self.ttl {
                return Ok(snap.clone());
            }
        }
        // Slow path: take write lock (also acts as the singleflight gate).
        // Re-check after acquiring: another stale caller may have already
        // refreshed.
        let mut guard = self.state.write().await;
        if let Some((snap, at)) = guard.as_ref() {
            if at.elapsed() < self.ttl {
                return Ok(snap.clone());
            }
        }
        let fresh = Arc::new(self.fetch().await?);
        *guard = Some((fresh.clone(), Instant::now()));
        Ok(fresh)
    }

    async fn fetch(&self) -> Result<Snapshot> {
        let resp = self
            .client
            .get(&self.maintainer_url)
            .send()
            .await
            .with_context(|| format!("GET {} failed", self.maintainer_url))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!(
                "GET {} returned {}: {}",
                self.maintainer_url, status, body
            ));
        }
        let wire: SecretsSnapshotWire = resp.json().await.context("decode SecretsSnapshotWire")?;
        snapshot_from_wire(wire)
    }
}

/// Parse a `/secrets` snapshot (handler side).
pub fn snapshot_from_wire(wire: SecretsSnapshotWire) -> Result<Snapshot> {
    let SecretsSnapshotWire::V1 { shares, pq_epoch_keys } = wire;
    let mut entries: HashMap<(String, u64), ShareEntry> = HashMap::new();
    for sh in shares {
        let scalar_bytes = hex::decode(sh.scalar_le32_hex.trim_start_matches("0x"))
            .with_context(|| format!("decode scalar for keypair_id={}", sh.keypair_id))?;
        if scalar_bytes.len() != 32 {
            return Err(anyhow!(
                "scalar for keypair_id={} has length {} (want 32)",
                sh.keypair_id, scalar_bytes.len()
            ));
        }
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&scalar_bytes);
        entries.insert(
            (sh.keypair_id, sh.epoch),
            ShareEntry {
                scalar_le32: scalar,
                group_scheme: sh.group_scheme,
                expected_usage: sh.expected_usage,
                eval_point: sh.eval_point,
                note: sh.note,
            },
        );
    }
    let mut pq = HashMap::new();
    for k in pq_epoch_keys {
        let sk = hex::decode(k.xwing_dk_hex.trim_start_matches("0x"))
            .with_context(|| format!("decode PQ epoch key label={}", k.label))?;
        if sk.len() != pke_xwing::DECAPSULATION_KEY_BYTES {
            return Err(anyhow!(
                "PQ epoch key label={} has length {} (want {})",
                k.label,
                sk.len(),
                pke_xwing::DECAPSULATION_KEY_BYTES
            ));
        }
        pq.insert(k.label, pke_xwing::DecryptionKey { sk });
    }
    Ok(Snapshot {
        entries: Arc::new(entries),
        pq_epoch_keys: Arc::new(pq),
    })
}

// ── Enum facade used by http_server ──────────────────────────────────────────

pub enum SecretsProvider {
    Local(LocalSecrets),
    Remote(Arc<RemoteSecrets>),
}

impl SecretsProvider {
    pub async fn snapshot(&self) -> Result<Arc<Snapshot>> {
        match self {
            SecretsProvider::Local(l) => Ok(Arc::new(l.snapshot().await)),
            SecretsProvider::Remote(r) => r.snapshot().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn snapshot_wire_roundtrip() {
        let mut shares: HashMap<(String, u64), ShareEntry> = HashMap::new();
        shares.insert(
            ("0xkp".to_string(), 5),
            ShareEntry {
                scalar_le32: [0xab; 32],
                group_scheme: 0,
                expected_usage: crate::secret_usage::USAGE_BFIBE_BLS12381_SHORTPK_OTP_HMAC,
                eval_point: 2,
                note: "legacy ibe".to_string(),
            },
        );
        shares.insert(
            ("0xkp".to_string(), 6),
            ShareEntry {
                scalar_le32: [0xcd; 32],
                group_scheme: 1,
                expected_usage: crate::secret_usage::USAGE_BFIBE_BLS12381_SHORTSIG_AEAD,
                eval_point: 2,
                note: "default ibe".to_string(),
            },
        );

        let local = LocalSecrets::new(Arc::new(RwLock::new(shares)));

        let wire = local.snapshot_wire().await;
        let json = serde_json::to_string(&wire).unwrap();
        // Ensure the version tag is on the wire — that's the whole point of
        // the tagged-enum shape.
        assert!(json.contains("\"schema\":\"v1\""), "json missing schema tag: {json}");
        // No PQ keys: the field is omitted (the v5 wire shape).
        assert!(!json.contains("pq_epoch_keys"), "{json}");
        let parsed: SecretsSnapshotWire = serde_json::from_str(&json).unwrap();
        let SecretsSnapshotWire::V1 { shares, pq_epoch_keys } = parsed;
        assert!(pq_epoch_keys.is_empty());
        assert_eq!(shares.len(), 2);
        assert_eq!(shares[0].epoch, 5);
        assert_eq!(shares[0].group_scheme, 0);
        assert_eq!(
            shares[0].expected_usage,
            crate::secret_usage::USAGE_BFIBE_BLS12381_SHORTPK_OTP_HMAC
        );
        assert_eq!(shares[0].note, "legacy ibe");
        assert_eq!(shares[1].epoch, 6);
        assert_eq!(shares[1].group_scheme, 1);
        assert_eq!(
            shares[1].expected_usage,
            crate::secret_usage::USAGE_BFIBE_BLS12381_SHORTSIG_AEAD
        );
        assert_eq!(shares[1].note, "default ibe");
    }

    #[tokio::test]
    async fn snapshot_wire_empty_when_no_shares() {
        let local = LocalSecrets::new(Arc::new(RwLock::new(HashMap::new())));
        let SecretsSnapshotWire::V1 { shares, pq_epoch_keys } = local.snapshot_wire().await;
        assert!(shares.is_empty());
        assert!(pq_epoch_keys.is_empty());
    }

    /// The maintainer → handler channel carries the PQ epoch decryption keys by label.
    #[tokio::test]
    async fn snapshot_wire_carries_pq_epoch_keys() {
        let local = LocalSecrets::new(Arc::new(RwLock::new(HashMap::new())));
        let (ek7, dk7) = pke_xwing::keygen_from_seed(&[7u8; 32]);
        let (_, dk9) = pke_xwing::keygen_from_seed(&[9u8; 32]);
        local.pq_epoch_keys.write().await.insert(9, dk9.clone());
        local.pq_epoch_keys.write().await.insert(7, dk7.clone());

        let json = serde_json::to_string(&local.snapshot_wire().await).unwrap();
        let parsed: SecretsSnapshotWire = serde_json::from_str(&json).unwrap();
        let SecretsSnapshotWire::V1 { pq_epoch_keys, .. } = &parsed;
        assert_eq!(pq_epoch_keys.iter().map(|k| k.label).collect::<Vec<_>>(), vec![7, 9]);
        assert!(!format!("{parsed:?}").contains(&hex::encode(&dk7.sk)), "Debug must not print keys");

        let snap = snapshot_from_wire(parsed).unwrap();
        assert_eq!(snap.pq_epoch_dk(7), Some(&dk7));
        assert_eq!(snap.pq_epoch_dk(9), Some(&dk9));
        assert!(snap.pq_epoch_dk(8).is_none());
        let ct = pke_xwing::encrypt(&ek7, b"envelope", b"ad").unwrap();
        assert_eq!(pke_xwing::decrypt(snap.pq_epoch_dk(7).unwrap(), &ct, b"ad").unwrap(), b"envelope");

        // A v5 maintainer's snapshot (no field) parses as "no PQ keys".
        let old = r#"{"schema":"v1","shares":[]}"#;
        let snap = snapshot_from_wire(serde_json::from_str(old).unwrap()).unwrap();
        assert!(snap.pq_epoch_keys.is_empty());
        // Malformed key length is rejected.
        let bad = r#"{"schema":"v1","shares":[],"pq_epoch_keys":[{"label":1,"xwing_dk_hex":"0x00"}]}"#;
        assert!(snapshot_from_wire(serde_json::from_str(bad).unwrap()).is_err());
    }
}
