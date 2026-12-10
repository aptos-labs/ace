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
//! **PQ shares.** The snapshot also lists the PQ shares (proposal §8.3) this worker holds under
//! those two labels, for the `PqPrf` request path. A share is ≈ 488 KiB and immutable under its
//! `(keypair_id, label)`, so the JSON carries only its SHA3-256; a handler fetches each body once
//! from `GET {maintainer_url}/pq-share/<keypair_id>/<label>` and caches it while it stays listed
//! (`docs/auditor/wire-formats.md` §11.9).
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
        /// PQ shares held under the current / previous key label, by digest (absent = none).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pq_shares: Vec<PqShareWire>,
    },
}

/// Listing of one PQ share in the snapshot. The body is served separately
/// (`GET {maintainer_url}/pq-share/<keypair_id>/<label>`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PqShareWire {
    pub keypair_id: String,
    /// `pq_share_key` label the share is stored under (the attempt that produced it).
    pub label: u64,
    /// The share's committee slot (0-based).
    pub slot: u8,
    pub expected_usage: u64,
    /// SHA3-256 of the pilvi share wire bytes, `0x`-prefixed hex.
    pub sha3_256: String,
}

/// One PQ share this worker holds, with the on-chain usage mask of its secret.
#[derive(Clone)]
pub struct PqShareEntry {
    pub share: Arc<pilvi::Share>,
    pub expected_usage: u64,
    /// SHA3-256 of the pilvi share wire bytes (`pilvi::serialize_share`).
    pub digest: [u8; 32],
}

impl PqShareEntry {
    pub fn new(share: pilvi::Share, expected_usage: u64) -> Self {
        let digest = share_digest(&pilvi::serialize_share(&share));
        PqShareEntry { share: Arc::new(share), expected_usage, digest }
    }

    pub fn slot(&self) -> u8 {
        self.share.index()
    }
}

impl std::fmt::Debug for PqShareEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqShareEntry")
            .field("slot", &self.slot())
            .field("expected_usage", &self.expected_usage)
            .field("digest", &hex::encode(self.digest))
            .finish_non_exhaustive()
    }
}

fn share_digest(wire: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    Sha3_256::digest(wire).into()
}

/// `(keypair_id as 0x-hex, key label)`.
pub type PqShareKey = (String, u64);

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
    /// PQ shares by `(keypair_id, label)`.
    pub pq_shares: Arc<HashMap<PqShareKey, PqShareEntry>>,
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

    /// Labels of the PQ epoch keys held, newest first (the current label is tried first).
    pub fn pq_epoch_labels_desc(&self) -> Vec<u64> {
        let mut l: Vec<u64> = self.pq_epoch_keys.keys().copied().collect();
        l.sort_unstable_by(|a, b| b.cmp(a));
        l
    }

    /// This worker's PQ share of `keypair_id` stored under `label`.
    pub fn pq_share(&self, keypair_id: &str, label: u64) -> Option<&PqShareEntry> {
        self.pq_shares.get(&(keypair_id.to_string(), label))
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
    /// PQ shares under the current / previous label, refreshed by the maintainer loop from the
    /// state store. Empty without a state store.
    pub pq_shares: Arc<RwLock<HashMap<PqShareKey, PqShareEntry>>>,
}

impl LocalSecrets {
    pub fn new(shares: Arc<RwLock<HashMap<(String, u64), ShareEntry>>>) -> Self {
        LocalSecrets {
            shares,
            pq_epoch_keys: Arc::new(RwLock::new(HashMap::new())),
            pq_shares: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn snapshot(&self) -> Snapshot {
        Snapshot {
            entries: Arc::new(self.shares.read().await.clone()),
            pq_epoch_keys: Arc::new(self.pq_epoch_keys.read().await.clone()),
            pq_shares: Arc::new(self.pq_shares.read().await.clone()),
        }
    }

    /// Wire bytes of the PQ share of `(keypair_id, label)` (`GET /secrets/pq-share/…`).
    pub async fn pq_share_body(&self, keypair_id: &str, label: u64) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let key = (keypair_id.to_string(), label);
        let entry = self.pq_shares.read().await.get(&key).cloned()?;
        Some(pilvi::serialize_share(&entry.share))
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
        let mut pq_shares: Vec<PqShareWire> = self
            .pq_shares
            .read()
            .await
            .iter()
            .map(|((kid, label), e)| PqShareWire {
                keypair_id: kid.clone(),
                label: *label,
                slot: e.slot(),
                expected_usage: e.expected_usage,
                sha3_256: format!("0x{}", hex::encode(e.digest)),
            })
            .collect();
        pq_shares.sort_by(|a, b| (a.label, &a.keypair_id).cmp(&(b.label, &b.keypair_id)));
        SecretsSnapshotWire::V1 { shares, pq_epoch_keys, pq_shares }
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
    /// Parsed PQ shares by `(keypair_id, label)`, reused while the listing's digest is unchanged.
    pq_cache: std::sync::Mutex<HashMap<PqShareKey, PqShareEntry>>,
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
            pq_cache: std::sync::Mutex::new(HashMap::new()),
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
        let SecretsSnapshotWire::V1 { pq_shares, .. } = &wire;
        let listing = pq_shares.clone();
        let mut snap = snapshot_from_wire(wire)?;
        if !listing.is_empty() || !self.pq_cache.lock().unwrap().is_empty() {
            snap.pq_shares = Arc::new(self.refresh_pq_shares(&listing).await);
        }
        Ok(snap)
    }

    /// The PQ shares of `listing`: cached ones whose digest still matches, the others fetched
    /// from the maintainer. A share that cannot be fetched or does not match is left out (logged;
    /// retried on the next refresh). Shares no longer listed are dropped (zeroized).
    async fn refresh_pq_shares(&self, listing: &[PqShareWire]) -> HashMap<PqShareKey, PqShareEntry> {
        let cached = self.pq_cache.lock().unwrap().clone();
        let mut out = HashMap::new();
        for w in listing {
            let key = (w.keypair_id.clone(), w.label);
            let digest = match parse_digest(&w.sha3_256) {
                Ok(d) => d,
                Err(e) => {
                    crate::wlog!("network-node: [handler] pq share listing {}@{}: {:#}", w.keypair_id, w.label, e);
                    continue;
                }
            };
            if let Some(e) = cached.get(&key).filter(|e| e.digest == digest) {
                out.insert(key, e.clone());
                continue;
            }
            match self.fetch_pq_share(w, &digest).await {
                Ok(e) => {
                    out.insert(key, e);
                }
                Err(e) => crate::wlog!(
                    "network-node: [handler] fetch pq share {}@{}: {:#} (retrying on the next refresh)",
                    w.keypair_id,
                    w.label,
                    e
                ),
            }
        }
        *self.pq_cache.lock().unwrap() = out.clone();
        out
    }

    async fn fetch_pq_share(&self, w: &PqShareWire, digest: &[u8; 32]) -> Result<PqShareEntry> {
        let url = pq_share_url(&self.maintainer_url, &w.keypair_id, w.label);
        let resp = self.client.get(&url).send().await.with_context(|| format!("GET {url}"))?;
        if !resp.status().is_success() {
            return Err(anyhow!("GET {} returned {}", url, resp.status()));
        }
        let body = zeroize::Zeroizing::new(resp.bytes().await.context("read pq share body")?.to_vec());
        pq_share_entry_from_body(&body, w, digest)
    }
}

/// `{maintainer_url}/pq-share/<keypair_id>/<label>` (`maintainer_url` is the `/secrets` URL).
pub fn pq_share_url(maintainer_url: &str, keypair_id: &str, label: u64) -> String {
    format!("{}/pq-share/{}/{}", maintainer_url.trim_end_matches('/'), keypair_id, label)
}

fn parse_digest(h: &str) -> Result<[u8; 32]> {
    let b = hex::decode(h.trim_start_matches("0x")).context("digest hex")?;
    b.try_into().map_err(|_| anyhow!("digest must be 32 bytes"))
}

/// Check a fetched share body against its listing and parse it.
pub fn pq_share_entry_from_body(body: &[u8], w: &PqShareWire, digest: &[u8; 32]) -> Result<PqShareEntry> {
    if share_digest(body) != *digest {
        return Err(anyhow!("share body does not match the listed SHA3-256"));
    }
    let share = pilvi::deserialize_share(body).map_err(|e| anyhow!("pilvi share: {e}"))?;
    if share.index() != w.slot {
        return Err(anyhow!("share slot {} does not match the listed slot {}", share.index(), w.slot));
    }
    Ok(PqShareEntry { share: Arc::new(share), expected_usage: w.expected_usage, digest: *digest })
}

/// Parse a `/secrets` snapshot (handler side).
/// PQ share bodies are not part of the JSON: `pq_shares` of the result is empty (the remote
/// provider fills it, [`RemoteSecrets`]).
pub fn snapshot_from_wire(wire: SecretsSnapshotWire) -> Result<Snapshot> {
    let SecretsSnapshotWire::V1 { shares, pq_epoch_keys, pq_shares: _ } = wire;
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
        pq_shares: Arc::new(HashMap::new()),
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
        let SecretsSnapshotWire::V1 { shares, pq_epoch_keys, pq_shares } = parsed;
        assert!(pq_shares.is_empty());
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
        let SecretsSnapshotWire::V1 { shares, pq_epoch_keys, pq_shares } = local.snapshot_wire().await;
        assert!(pq_shares.is_empty());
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
