// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! [`PqNode`]: the maintainer-side state machine for PQ DKG and DKR (protocols.md §9).
//!
//! Each [`PqNode::tick`] starts the work of every role this node has in the sessions of the
//! [`PqView`]. Each session and role runs as a task of its own, concurrently with all others
//! (`node/work.rs`), and reads the chain and the state store to decide what to do:
//!
//! | Session | Role | What the node does |
//! |---|---|---|
//! | `pq_dkg` | worker | touch (also once the dealing phase's deadline has passed); commit its `pq_vss` dealing (and serve it); pull, verify, store and ACK the dealings to it; reveal on complaint; once DONE, sum the contributions of every qualified dealer (at least n − f) into its share |
//! | `pq_dkr` | old holder `i` | touch (as for `pq_dkg`); commit its dual `pq_vss` dealing (fresh mask; serve it); pull, store, ACK; reveal; after Q_ρ freezes, serve the signed masked opening `y_i = s_i + ρ_i`, `ρ_i` summed over all of Q_ρ, to every new holder |
//! | `pq_dkr` | new holder `k` | pull, store, ACK its new-segment positions; after Q_ρ freezes, pull the masked openings from every old holder, RS-decode `x = r + ρ`, persist `s'_k = x − Σ_{j∈Q_ρ} b_j(β'_k)`, post the opening digest |
//!
//! **Recipients pull** (protocols.md §9.6; [`super::wire`]). A recipient asks the
//! dealer for its ciphertext once the dealer's commitment is on chain, and keeps asking with
//! backoff until it has it or the session leaves RECIPIENT_ACK. It stores what it fetched
//! before it ACKs, so the on-chain ACK means "I verified and durably stored my share". A new
//! holder asks every old holder for its masked opening once Q_ρ is frozen, until its new share
//! is assembled. The serving side ([`PqServe`], [`PqNode::serve`]) answers only signed requests
//! from the holder of the position asked about, rate-limited per requester. A dealer serves
//! while its session is in RECIPIENT_ACK or DEALER_REVEAL; an old holder serves while it still
//! has its old share (it stops when the share is erased).
//!
//! **Nothing authoritative lives in memory.** The in-memory maps are caches (regenerated
//! dealings, pull backoff, the masked opening) or "already finished" markers; a restarted node
//! rebuilds everything from the chain and the state store and resumes. Dealings are
//! deterministic in the dealing seed (derandomized X-Wing encapsulation), so a restarted dealer
//! serves byte-identical ciphertexts, whose digests are on chain, without storing them.
//!
//! ## State-store layout
//!
//! Labels are `pq_share_key` key labels (one per transition attempt, assigned by `network`; not
//! epoch numbers). A session's *attempt label* is its `key_epoch` (the attempt that created it;
//! every VSS session of it pins exactly that label or `NO_KEY_EPOCH`); its output share is stored
//! under it. A DKR's *old label* is the `key_epoch` of its `previous_session`, under which the old
//! share `s_i` is stored. A DKR old holder checks that the stored `s_i` was produced by
//! `previous_session`. `<A>` below is the attempt label, 20 digits ([`keys::attempt_prefix`]).
//!
//! | Item | Where | Erased |
//! |---|---|---|
//! | final share | `share/<keypair_id>` at the attempt label: `0x01 ‖ producing session (32) ‖ pilvi share` | GC (current + previous epoch labels kept) |
//! | verified VSS share, DKG or new segment (`f_j(β_k)`, `b_j(β'_k)`) | scratch `vss/<session>/<p>` at the attempt label | once the final share is persisted |
//! | verified VSS share, old segment (`a_j(β_i)`) | scratch `att/<A>/vss/<session>/<p>` at the DKR's old label | GC, in the same pass as `s_i` (`A(β_i)` never outlives `s_i`) |
//! | `dkr_seed` | scratch `att/<A>/dkr-seed` at the DKR's old label ([`keys::dkr_seed`]) | as `a_j(β_i)` |
//! | received masked opening from old slot `i` | scratch `open/<dkr>/<i>` at the attempt label | once `s'_k` is persisted |
//! | opening digest | scratch `digest/<dkr>` at the attempt label | once posted |
//! | the attempt's epoch-change session | scratch `att/<A>/ec` at the attempt label ([`PqNode::note_attempt`]) | with the label |
//!
//! Positions pinned `NO_KEY_EPOCH` (no key in the attempt's key set) have no ciphertext and no
//! scratch: their share is recomputed from the public reveal when needed.
//!
//! **FAILED attempts** (protocols.md §9.5). [`PqNode::erase_attempt`] deletes everything of the
//! attempt: the attempt label (epoch seed, any share assembled in it, its scratch) and every
//! `att/<A>/` entry under any label (`a_j(β_i)`, `dkr_seed`), plus the in-memory caches of its
//! sessions (regenerated dealings, the masked opening `y_i`). `ρ_i`, `Δ(0)` and `x` never leave
//! the functions that compute them. Old shares are untouched (they live under the old label).
//!
//! **Dealing seeds.** A DKG dealer derives its dealing seed from the epoch seed of the attempt
//! label (this attempt's key, even if it registered too late to be in the key set). A DKR dealer
//! (an old holder) derives it from the attempt's `dkr_seed` under the old label, so its dual
//! polynomials `a_j`, `b_j` become unrecoverable no later than its old share (protocols.md §9.5).
//! An old holder that does not hold its old share (lost store) does not deal and sits the DKR out.
//!
//! **Masked openings.** An old holder serves `y_i` only if it ACKed (was not publicly revealed
//! in) at least f + 1 of the `Q_ρ` sessions ([`may_serve_masked_opening`]): at most f `Q_ρ`
//! dealers are malicious, so one of those sessions has an honest dealer whose `a_j(β_i)` stays
//! hidden, and `y_i = s_i + ρ_i` hides `s_i`. Revealed positions elsewhere in `Q_ρ` do not
//! matter: a malicious dealer can get any honest recipient revealed, and revealing an honest
//! node's share of a malicious dealer's polynomial leaks nothing the dealer did not know. An
//! honest node that was online ACKed every honest dealing (at least n − f ≥ f + 1), so it always
//! serves. A node below the bound (it missed the ACK window, or had no key in the attempt's key
//! set) withholds `y_i`; it counts toward f. A new holder whose opening-key pin is
//! `NO_KEY_EPOCH` receives no openings and sits the DKR out.

mod work;

use super::chain::*;
use super::keys;
use super::limits::{ChainLimits, LimitedChain};
use super::transport::{Backoff, FetchError, PqServe, PqTransport, RateLimit, RateLimiter, RetryPolicy, ServeError};
use super::types::{addr_hex, Addr, VssLayout};
use super::vss::{CommitView, Dealing, VssBackend, VssParams};
use super::wire::{self, DealingMsg, MsgKind, OpeningMsg, PullRequest, SignedPullRequest, WIRE_VERSION};
use crate::wlog;
use ace_state_store::PqState;
use anyhow::{anyhow, bail, Context, Result};
use futures::future::{join_all, try_join_all};
use rand::RngCore;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OnceCell, Semaphore};
use vss_common::{pke, pke_xwing, should_submit_rotating_touch};
use work::{InFlight, VssCtx};
use zeroize::Zeroizing;

// ── Share records and scratch names ──────────────────────────────────────────

/// Version byte of a stored share record.
pub const SHARE_RECORD_VERSION: u8 = 1;

/// The withholding rule for masked openings (protocols.md §9.4 step 3): old holder `i` serves
/// `y_i = s_i + ρ_i`, `ρ_i = Σ_{j∈Q_ρ} a_j(β_i)`, only if it ACKed at least f + 1 of the Q_ρ
/// sessions (`acked_in_q_rho`; f of the old committee). At most f Q_ρ dealers are malicious, so
/// one ACKed session has an honest dealer whose `a_j(β_i)` was never revealed, and `ρ_i` hides
/// `s_i`. Positions revealed in other Q_ρ sessions do not matter.
pub fn may_serve_masked_opening(acked_in_q_rho: usize, f: usize) -> bool {
    acked_in_q_rho > f
}

/// `0x01 ‖ producing session (32) ‖ pilvi share wire bytes` (kind 0x01).
pub fn encode_share_record(session: &Addr, share: &pilvi::Share) -> Zeroizing<Vec<u8>> {
    let body = pilvi::serialize_share(share);
    let mut out = Zeroizing::new(Vec::with_capacity(33 + body.len()));
    out.push(SHARE_RECORD_VERSION);
    out.extend_from_slice(session);
    out.extend_from_slice(&body);
    out
}

pub fn decode_share_record(b: &[u8]) -> Result<(Addr, pilvi::Share)> {
    let session = share_record_session(b).ok_or_else(|| anyhow!("malformed share record"))?;
    let share = pilvi::deserialize_share(&b[33..]).map_err(|e| anyhow!("share record: pilvi: {e}"))?;
    Ok((session, share))
}

fn share_record_session(b: &[u8]) -> Option<Addr> {
    if b.len() < 33 || b[0] != SHARE_RECORD_VERSION {
        return None;
    }
    b[1..33].try_into().ok()
}

fn vss_name(vss: &Addr, position: usize) -> String {
    format!("vss/{}/{}", hex::encode(vss), position)
}

/// Old-segment share of attempt `attempt`, stored under the DKR's old label.
fn old_vss_name(attempt: u64, vss: &Addr, position: usize) -> String {
    format!("{}{}", keys::attempt_prefix(attempt), vss_name(vss, position))
}

fn attempt_session_name(attempt: u64) -> String {
    format!("{}ec", keys::attempt_prefix(attempt))
}

fn opening_prefix(dkr: &Addr) -> String {
    format!("open/{}/", hex::encode(dkr))
}

fn opening_name(dkr: &Addr, sender_pos: u64) -> String {
    format!("{}{}", opening_prefix(dkr), sender_pos)
}

fn digest_name(dkr: &Addr) -> String {
    format!("digest/{}", hex::encode(dkr))
}

fn short(a: &Addr) -> String {
    hex::encode(&a[..4])
}

/// A `pq_dkg` state in which the dealing phase runs (VSS sessions are created or dealt).
fn dkg_dealing(state: u8) -> bool {
    state == DKG_STATE_START_VSSS || state == DKG_STATE_VSS_IN_PROGRESS
}

/// As [`dkg_dealing`], for `pq_dkr`.
fn dkr_dealing(state: u8) -> bool {
    state == DKR_STATE_START_VSSS || state == DKR_STATE_VSS_IN_PROGRESS
}

// ── Configuration and view ───────────────────────────────────────────────────

/// Who submits `pq_dkg::touch_entry` / `pq_dkr::touch_entry`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TouchPolicy {
    /// Every participant on every tick (tests, small committees).
    All,
    /// Every participant while sessions are being created (each touch creates one); afterwards
    /// one rotating old-committee member per second, as v5's dkg-worker does.
    Rotating,
}

#[derive(Clone, Debug)]
pub struct PqConfig {
    pub touch: TouchPolicy,
    /// Backoff between pulls of the same item (a dealing position, or one old holder's opening).
    pub retry: RetryPolicy,
    /// Per-requester limit on the pulls this node serves.
    pub serve_rate: RateLimit,
    /// Pulls served concurrently; more are answered 503 (retry).
    pub max_concurrent_serves: usize,
    /// Pulls this node has outstanding to one peer. 1: a node pulls from all its dealers at once,
    /// but a dealer sees at most one pull from each peer at a time (n − 1 in all, against its
    /// `max_concurrent_serves`), and a peer that does not answer holds up only pulls from itself.
    pub max_pulls_per_peer: usize,
    /// Caps on this node's concurrent chain reads and transactions ([`ChainLimits`]).
    pub chain_limits: ChainLimits,
    /// Extra time after `pq_vss`'s ACK window before a dealer takes the public reveal path for
    /// recipients that did not ACK (each revealed opening becomes public, so give slow
    /// recipients a chance first).
    pub reveal_grace_micros: u64,
    #[cfg(test)]
    pub faults: Faults,
}

impl Default for PqConfig {
    fn default() -> Self {
        PqConfig {
            touch: TouchPolicy::Rotating,
            retry: RetryPolicy::default(),
            serve_rate: RateLimit::default(),
            max_concurrent_serves: 8,
            max_pulls_per_peer: 1,
            chain_limits: ChainLimits::default(),
            reveal_grace_micros: 20_000_000,
            #[cfg(test)]
            faults: Faults::default(),
        }
    }
}

/// Misbehavior for the in-process tests.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Faults {
    /// Serve a wrong (but correctly signed and encrypted) masked opening.
    pub corrupt_openings: bool,
    /// Never serve masked openings (answer "not ready").
    pub withhold_openings: bool,
    /// As a dealer, never serve the ciphertext of this global position (answer "not ready"), so
    /// its holder cannot ACK and the position goes to the public reveal path.
    pub withhold_dealing_to: Option<usize>,
    /// Never pull or ACK dealings of sessions dealt by other nodes (its own session is handled
    /// normally), so the other dealers must reveal this node's positions.
    pub withhold_acks_from_others: bool,
}

/// What the maintainer wants worked on this tick.
#[derive(Clone, Debug, Default)]
pub struct PqView {
    /// The running transition attempt's key label (`network::pq_key_labels().pending`) if this
    /// node must register a key for it (`epoch_change::pq_needs_key`): make sure a key is
    /// registered under exactly that label. `None`: only make sure some key exists (bootstrap
    /// label 0).
    pub key_label: Option<u64>,
    /// `pq_dkg` / `pq_dkr` sessions to work on (the running transition's subsessions and the
    /// current secrets).
    pub sessions: Vec<Addr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Role {
    Dkg,
    OldHolder,
    NewHolder,
    DkrCleanup,
    /// A `pq_vss` session in which this node has nothing left to do: it is over, or this node
    /// does not deal it and every position of this node is ACKed or cannot be.
    Vss,
}

/// Where a dealer's dealing seed comes from (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeedSource {
    /// DKG: the epoch seed of this label (the attempt label).
    Epoch(u64),
    /// DKR: the attempt's `dkr_seed`, stored under the old label.
    Dkr { old_label: u64, attempt: u64 },
}

struct CachedDealing {
    dealing: Dealing,
    /// BCS(`pke::Ciphertext`) per global position.
    cts: Vec<Vec<u8>>,
    digests: Vec<[u8; 32]>,
}

// ── The node ─────────────────────────────────────────────────────────────────

/// How long a requester's on-chain authentication key is cached by the serving side.
const AUTH_KEY_CACHE_TTL: Duration = Duration::from_secs(60);
const AUTH_KEY_CACHE_MAX: usize = 4096;

pub struct PqNode {
    /// The chain, with [`PqConfig::chain_limits`] applied.
    chain: Arc<dyn PqChain>,
    store: Arc<PqState>,
    vss: Arc<dyn VssBackend>,
    transport: Arc<dyn PqTransport>,
    sk: ed25519_dalek::SigningKey,
    cfg: PqConfig,
    limiter: RateLimiter,
    serve_slots: Semaphore,
    /// Work items running (`node/work.rs`).
    inflight: Arc<InFlight>,
    /// Peer → its pull slots ([`PqConfig::max_pulls_per_peer`]).
    peer_pulls: Mutex<HashMap<Addr, Arc<Semaphore>>>,
    /// Held while an attempt's `dkr_seed` may be created: every DKR of the attempt deals from
    /// the same one, so two dealers must never both sample it.
    seed_lock: tokio::sync::Mutex<()>,
    // Caches and markers only (see module docs).
    /// VSS session this node deals → where its dealing seed comes from (set by the session's VSS
    /// item; until then pulls are answered "not ready").
    serve_src: Mutex<HashMap<Addr, SeedSource>>,
    auth_keys: Mutex<HashMap<Addr, ([u8; 32], Instant)>>,
    key_target_done: Mutex<Option<Option<u64>>>,
    /// DKR → its old label (`previous_session.key_epoch`).
    prev_labels: Mutex<HashMap<Addr, u64>>,
    /// Dual VSS session → (old label of its DKR, attempt label): where old-segment scratch lives.
    vss_old_labels: Mutex<HashMap<Addr, (u64, u64)>>,
    /// PQ session or VSS session → its attempt label (to drop caches of a FAILED attempt).
    session_attempts: Mutex<HashMap<Addr, u64>>,
    /// Attempt labels erased by [`PqNode::erase_attempt`]: their sessions are not worked on.
    abandoned: Mutex<HashSet<u64>>,
    /// VSS session → its regenerated dealing, computed once however many callers (dealer work,
    /// concurrent serves) ask for it at the same time.
    dealings: Mutex<HashMap<Addr, Arc<OnceCell<Arc<CachedDealing>>>>>,
    masked: Mutex<HashMap<Addr, Arc<Zeroizing<Vec<u8>>>>>,
    /// DKR with a cached `y_i` → (old label, keypair id): the old share the cache depends on.
    masked_src: Mutex<HashMap<Addr, (u64, String)>>,
    opening_msgs: Mutex<HashMap<(Addr, u64), Arc<Vec<u8>>>>,
    backoff: Backoff,
    done: Mutex<HashSet<(Addr, Role)>>,
    warned: Mutex<HashSet<String>>,
}

type ServeResult = std::result::Result<Vec<u8>, ServeError>;

fn rejected(e: impl std::fmt::Display) -> ServeError {
    ServeError::Rejected(e.to_string())
}

fn forbidden(e: impl std::fmt::Display) -> ServeError {
    ServeError::Forbidden(e.to_string())
}

fn not_ready(e: impl std::fmt::Display) -> ServeError {
    ServeError::NotReady(e.to_string())
}

fn gone(e: impl std::fmt::Display) -> ServeError {
    ServeError::Gone(e.to_string())
}

fn internal(e: anyhow::Error) -> ServeError {
    ServeError::Internal(format!("{e:#}"))
}

impl PqNode {
    pub fn new(
        chain: Arc<dyn PqChain>,
        store: Arc<PqState>,
        vss: Arc<dyn VssBackend>,
        transport: Arc<dyn PqTransport>,
        sk: ed25519_dalek::SigningKey,
        cfg: PqConfig,
    ) -> Self {
        PqNode {
            chain: Arc::new(LimitedChain::new(chain, cfg.chain_limits)),
            store,
            vss,
            transport,
            sk,
            limiter: RateLimiter::new(cfg.serve_rate),
            serve_slots: Semaphore::new(cfg.max_concurrent_serves.max(1)),
            inflight: InFlight::new(),
            peer_pulls: Mutex::new(HashMap::new()),
            seed_lock: tokio::sync::Mutex::new(()),
            cfg,
            serve_src: Mutex::new(HashMap::new()),
            auth_keys: Mutex::new(HashMap::new()),
            key_target_done: Mutex::new(None),
            prev_labels: Mutex::new(HashMap::new()),
            vss_old_labels: Mutex::new(HashMap::new()),
            session_attempts: Mutex::new(HashMap::new()),
            abandoned: Mutex::new(HashSet::new()),
            dealings: Mutex::new(HashMap::new()),
            masked: Mutex::new(HashMap::new()),
            masked_src: Mutex::new(HashMap::new()),
            opening_msgs: Mutex::new(HashMap::new()),
            backoff: Backoff::default(),
            done: Mutex::new(HashSet::new()),
            warned: Mutex::new(HashSet::new()),
        }
    }

    pub fn me(&self) -> Addr {
        self.chain.me()
    }

    #[cfg(test)]
    pub fn store_for_testing(&self) -> &PqState {
        &self.store
    }

    /// The share of `keypair_id` stored under `label`, with the session that produced it.
    pub async fn load_share(&self, keypair_id: &Addr, label: u64) -> Result<Option<(Addr, pilvi::Share)>> {
        match self.store.get_share(&addr_hex(keypair_id), label).await? {
            None => Ok(None),
            Some(raw) => decode_share_record(&raw).map(Some),
        }
    }

    /// Record that attempt `label` belongs to epoch-change session `ec` (scratch `att/<A>/ec` at
    /// `label`), so that after a restart the maintainer can still ask the chain whether the
    /// attempt FAILED. Idempotent.
    pub async fn note_attempt(&self, label: u64, ec: &Addr) -> Result<()> {
        let name = attempt_session_name(label);
        if self.store.get_scratch(label, &name).await?.is_none() {
            self.store.put_scratch(label, &name, ec).await?;
        }
        Ok(())
    }

    /// Attempt labels this node holds material of, with the epoch-change session recorded for
    /// each (if any): every label with a seed, share or scratch, and every `att/<A>/` prefix.
    pub async fn attempt_records(&self) -> Result<Vec<(u64, Option<Addr>)>> {
        let mut labels: HashSet<u64> = self.store.epochs().await.into_iter().collect();
        for (_, name) in self.store.scratch_entries("att/").await {
            if let Some(a) = name.strip_prefix("att/").and_then(|r| r.get(..20)).and_then(|d| d.parse().ok()) {
                labels.insert(a);
            }
        }
        let mut out = Vec::with_capacity(labels.len());
        for l in labels {
            let ec = self
                .store
                .get_scratch(l, &attempt_session_name(l))
                .await?
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok());
            out.push((l, ec));
        }
        out.sort();
        Ok(out)
    }

    /// Erase everything of FAILED attempt `label` (module docs) and stop working on its sessions.
    /// Returns the number of store entries deleted.
    pub async fn erase_attempt(&self, label: u64) -> Result<usize> {
        self.abandoned.lock().unwrap().insert(label);
        self.forget_attempt(label);
        let entries = self.store.scratch_entries(&keys::attempt_prefix(label)).await;
        self.store.delete_scratch_entries(&entries).await?;
        let r = self.store.gc_where(|l| l != label).await?;
        Ok(entries.len() + r.seeds_deleted.len() + r.shares_deleted.len() + r.scratch_deleted.len())
    }

    /// Drop the in-memory caches of every session of attempt `label`.
    fn forget_attempt(&self, label: u64) {
        let sessions: Vec<Addr> = {
            let mut m = self.session_attempts.lock().unwrap();
            let s = m.iter().filter(|(_, l)| **l == label).map(|(a, _)| *a).collect();
            m.retain(|_, l| *l != label);
            s
        };
        self.forget_vss(&sessions);
        for s in &sessions {
            self.drop_opening_caches(s);
        }
        let mut src = self.serve_src.lock().unwrap();
        let mut old = self.vss_old_labels.lock().unwrap();
        let mut prev = self.prev_labels.lock().unwrap();
        for s in &sessions {
            src.remove(s);
            old.remove(s);
            prev.remove(s);
        }
    }

    /// Drop the cached masked opening of DKR `d` and the messages built from it.
    fn drop_opening_caches(&self, d: &Addr) {
        self.masked.lock().unwrap().remove(d);
        self.masked_src.lock().unwrap().remove(d);
        self.opening_msgs.lock().unwrap().retain(|(s, _), _| s != d);
    }

    /// Drop opening caches whose old share has been erased (by GC): nothing is served from them
    /// any more.
    async fn prune_opening_caches(&self) {
        let entries: Vec<(Addr, u64, String)> =
            self.masked_src.lock().unwrap().iter().map(|(d, (l, k))| (*d, *l, k.clone())).collect();
        for (d, label, kid) in entries {
            if !self.store.share_ids(label).await.contains(&kid) {
                self.drop_opening_caches(&d);
            }
        }
    }

    fn is_abandoned(&self, label: u64) -> bool {
        self.abandoned.lock().unwrap().contains(&label)
    }

    fn note_sessions(&self, label: u64, sessions: impl IntoIterator<Item = Addr>) {
        let mut m = self.session_attempts.lock().unwrap();
        for s in sessions {
            m.insert(s, label);
        }
    }

    // ── helpers ─────────────────────────────────────────────────────────────

    fn is_done(&self, s: &Addr, role: Role) -> bool {
        self.done.lock().unwrap().contains(&(*s, role))
    }

    fn mark_done(&self, s: &Addr, role: Role) {
        self.done.lock().unwrap().insert((*s, role));
    }

    fn warn_once(&self, key: String, msg: impl FnOnce() -> String) {
        if self.warned.lock().unwrap().insert(key) {
            wlog!("{}", msg());
        }
    }

    fn should_touch(&self, creating: bool, idx: Option<usize>, n: usize) -> bool {
        match self.cfg.touch {
            TouchPolicy::All => true,
            TouchPolicy::Rotating => creating || idx.is_some_and(|i| should_submit_rotating_touch(i, n)),
        }
    }

    /// Whether a running dealing phase (`in_progress`) has passed its deadline (`expired(now)`):
    /// then every participant touches, whatever its rotating slot, so the phase closes promptly
    /// (the chain closes it only on a `touch`).
    async fn phase_expired(&self, in_progress: bool, expired: impl FnOnce(u64) -> bool) -> bool {
        if !in_progress {
            return false;
        }
        match self.chain.now_micros().await {
            Ok(now) => expired(now),
            Err(e) => {
                wlog!("pq: read ledger time: {:#}", e);
                false
            }
        }
    }

    async fn has_share_from(&self, keypair_id: &str, label: u64, session: &Addr) -> Result<bool> {
        Ok(self
            .store
            .get_share(keypair_id, label)
            .await?
            .and_then(|raw| share_record_session(&raw))
            .is_some_and(|s| s == *session))
    }

    fn params(v: &PqVssSession) -> VssParams {
        VssParams { session: v.addr, layout: v.layout }
    }

    /// One pull of `kind` for `session` / `requester_pos` from `from` (answered in-process when
    /// it is this node), once one of `from`'s pull slots is free.
    async fn fetch_item(&self, from: &Addr, kind: MsgKind, session: &Addr, requester_pos: u64) -> Result<Vec<u8>, FetchError> {
        let req = SignedPullRequest::signed(&self.sk, kind, *session, self.me(), requester_pos, *from);
        if *from == self.me() {
            return self.serve_verified(kind, &req.request).await.map_err(ServeError::into_fetch_error);
        }
        let slots = self.peer_pulls.lock().unwrap().entry(*from).or_insert_with(|| {
            Arc::new(Semaphore::new(self.cfg.max_pulls_per_peer.max(1)))
        }).clone();
        let _slot = slots.acquire().await.map_err(|e| FetchError::Retry(e.to_string()))?;
        self.transport.fetch(from, wire::encode(&req)).await
    }

    /// Pull item `(kind, session, slot)` from `from` unless it is backing off, check and store it
    /// with `accept`. `true` = stored now. A "never" answer stops further pulls of the item.
    async fn pull<F, Fut>(&self, from: &Addr, kind: MsgKind, session: &Addr, slot: u64, requester_pos: u64, accept: F) -> bool
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        if !self.backoff.due(kind, session, slot) {
            return false;
        }
        let r = match self.fetch_item(from, kind, session, requester_pos).await {
            Ok(body) => accept(body).await.map_err(|e| FetchError::Retry(format!("{e:#}"))),
            Err(e) => Err(e),
        };
        match r {
            Ok(()) => {
                self.backoff.record(kind, session, slot, true, &self.cfg.retry);
                true
            }
            Err(FetchError::Gone(m)) => {
                self.backoff.give_up(kind, session, slot);
                wlog!("pq: [pull {}] {:?} {} from {}: {} (not asking again)", short(session), kind, slot, short(from), m);
                false
            }
            Err(FetchError::Retry(m)) => {
                self.backoff.record(kind, session, slot, false, &self.cfg.retry);
                self.warn_once(format!("pull/{:?}/{}/{}", kind, hex::encode(session), slot), || {
                    format!("pq: [pull {}] {:?} {} from {}: {} (retrying with backoff)", short(session), kind, slot, short(from), m)
                });
                false
            }
        }
    }

    /// Where this node keeps its verified share at `position` of `v` (module docs): `None` for a
    /// `NO_KEY_EPOCH` position (nothing is stored); `att/<A>/vss/…` under the DKR's old label for
    /// an old-segment position; `vss/…` under the pinned (attempt) label otherwise. Errors while
    /// the parent DKR of a dual session has not been seen yet.
    fn vss_scratch_slot(&self, v: &PqVssSession, position: usize) -> Result<Option<(u64, String)>> {
        let pin = *v
            .s
            .recipient_key_epochs
            .get(position)
            .ok_or_else(|| anyhow!("position {position} out of range"))?;
        if pin == NO_KEY_EPOCH {
            return Ok(None);
        }
        if let VssLayout::Dual { n_old, .. } = v.layout {
            if position < n_old {
                let old = self.vss_old_labels.lock().unwrap().get(&v.addr).copied();
                let (old_label, attempt) =
                    old.ok_or_else(|| anyhow!("parent DKR of dual session {} not seen yet", short(&v.addr)))?;
                return Ok(Some((old_label, old_vss_name(attempt, &v.addr, position))));
            }
        }
        Ok(Some((pin, vss_name(&v.addr, position))))
    }

    /// The verified share this node holds at `position` of `v`: from the state store, or, if
    /// the dealer revealed it publicly, from chain (then stored, unless the position has no key).
    async fn received_share(&self, v: &PqVssSession, position: usize) -> Result<Option<pilvi::Share>> {
        let slot = self.vss_scratch_slot(v, position)?;
        if let Some((l, name)) = &slot {
            if let Some(b) = self.store.get_scratch(*l, name).await? {
                return Ok(Some(pilvi::deserialize_share(&b).map_err(|e| anyhow!("stored VSS share: pilvi: {e}"))?));
            }
        }
        if v.s.state_code == VSS_STATE_SUCCESS && v.s.reveal_verified.get(position).copied().unwrap_or(false) {
            let reveal = self.chain.vss_revealed_opening(&v.addr, position as u64).await?;
            let z = self.chain.vss_z(&v.addr).await?;
            let commitments = v.commitments32()?;
            let z_hash = v.z_hash32()?;
            let view = CommitView { commitments: &commitments, z_hash: &z_hash };
            let share = self.vss.share_from_reveal(&Self::params(v), position, &reveal, &z, &view)?;
            if let Some((l, name)) = &slot {
                self.store.put_scratch(*l, name, &pilvi::serialize_share(&share)).await?;
            }
            self.warn_once(format!("revealed/{}/{}", hex::encode(v.addr), position), || {
                format!("pq: [vss {}] position {} recovered from the public reveal", short(&v.addr), position)
            });
            return Ok(Some(share));
        }
        Ok(None)
    }

    // ── DKG ─────────────────────────────────────────────────────────────────

    /// The `pq_dkg` item: touch; start the VSS items; once DONE, sum the contributions.
    async fn dkg_step(self: &Arc<Self>, g_addr: &Addr) -> Result<()> {
        if self.is_done(g_addr, Role::Dkg) {
            return Ok(());
        }
        let g = self.chain.pq_dkg(g_addr).await?;
        let label = g.key_epoch;
        if self.is_abandoned(label) {
            self.mark_done(g_addr, Role::Dkg);
            return Ok(());
        }
        self.note_sessions(label, std::iter::once(*g_addr).chain(g.vss_sessions.iter().copied()));
        let me = self.me();
        let Some(my_idx) = g.workers.iter().position(|w| *w == me) else {
            self.mark_done(g_addr, Role::Dkg);
            return Ok(());
        };
        if self.has_share_from(&addr_hex(g_addr), label, g_addr).await? {
            self.dkg_cleanup(&g, my_idx).await;
            self.mark_done(g_addr, Role::Dkg);
            return Ok(());
        }
        if g.state == DKG_STATE_FAIL {
            wlog!("pq: [dkg {}] session failed", short(g_addr));
            self.mark_done(g_addr, Role::Dkg);
            return Ok(());
        }
        let g = self.dkg_dealing_phase(g_addr, g, my_idx).await?;
        if g.state != DKG_STATE_DONE {
            return Ok(());
        }
        self.forget_vss(&g.vss_sessions);
        if self.dkg_finish(g_addr, &g, my_idx).await? {
            self.dkg_cleanup(&g, my_idx).await;
            self.mark_done(g_addr, Role::Dkg);
        }
        Ok(())
    }

    /// While the DKG's dealing phase runs: start the VSS items, touch, start the items of the
    /// sessions the touch created. Returns the session as last read.
    async fn dkg_dealing_phase(self: &Arc<Self>, g_addr: &Addr, mut g: PqDkgSession, my_idx: usize) -> Result<PqDkgSession> {
        if !dkg_dealing(g.state) {
            return Ok(g);
        }
        let label = g.key_epoch;
        // Dealing seed: this attempt's epoch seed (label = the session's key_epoch; module docs).
        // Also used when our own position is NO_KEY (key registered too late).
        let seed = self.store.get_epoch_seed(label).await?.map(|_| SeedSource::Epoch(label));
        let ctx = VssCtx { attempt: label, seed };
        self.note_sessions(label, g.vss_sessions.iter().copied());
        self.start_vss(&g.vss_sessions, ctx);
        let touch = self.should_touch(g.state == DKG_STATE_START_VSSS, Some(my_idx), g.workers.len())
            || self.phase_expired(g.state == DKG_STATE_VSS_IN_PROGRESS, |now| g.dealing_phase_expired(now)).await;
        if !touch {
            return Ok(g);
        }
        let known = g.vss_sessions.len();
        match self.chain.touch_pq_dkg(g_addr).await {
            Ok(()) => g = self.chain.pq_dkg(g_addr).await?,
            Err(e) => wlog!("pq: [dkg {}] touch: {:#}", short(g_addr), e),
        }
        if dkg_dealing(g.state) {
            self.note_sessions(label, g.vss_sessions.iter().copied());
            self.start_vss(g.vss_sessions.get(known..).unwrap_or_default(), ctx);
        }
        Ok(g)
    }

    /// DKG DONE: sum the contributions of every qualified dealer into this node's share and
    /// persist it. `false` while a contribution is missing.
    async fn dkg_finish(&self, g_addr: &Addr, g: &PqDkgSession, my_idx: usize) -> Result<bool> {
        let (label, kid) = (g.key_epoch, addr_hex(g_addr));
        let qualified: Vec<usize> = (0..g.vss_sessions.len()).filter(|&j| g.qualified.get(j).copied().unwrap_or(false)).collect();
        let addrs: Vec<Addr> = qualified.iter().map(|&j| g.vss_sessions[j]).collect();
        let mut parts = Vec::with_capacity(addrs.len());
        for (j, (_, s)) in qualified.iter().zip(self.received_shares(&addrs, my_idx).await?) {
            let Some(s) = s else {
                self.warn_once(format!("dkg-missing/{kid}/{j}"), || {
                    format!("pq: [dkg {}] no share from qualified dealer {} (ACKed but not in the store?)", short(g_addr), j)
                });
                return Ok(false);
            };
            parts.push(s);
        }
        let share = pilvi::aggregate(&parts).map_err(|e| anyhow!("pilvi aggregate: {e}"))?;
        drop(parts);
        if share.index() as usize != my_idx {
            bail!("aggregated share has index {} but this node is worker {}", share.index(), my_idx);
        }
        self.store
            .put_share(&kid, label, &encode_share_record(g_addr, &share))
            .await
            .context("persist DKG share")?;
        wlog!("pq: [dkg {}] share persisted (label {}, {} qualified dealers)", short(g_addr), label, qualified.len());
        Ok(true)
    }

    /// This node's verified share at `position` of each of `sessions`, read concurrently, in
    /// order, with the session state it was read from (`None` where neither stored nor revealed).
    async fn received_shares(&self, sessions: &[Addr], position: usize) -> Result<Vec<(PqVssSession, Option<pilvi::Share>)>> {
        try_join_all(sessions.iter().map(|a| async move {
            let v = self.chain.pq_vss(a).await?;
            let s = self.received_share(&v, position).await?;
            Ok::<_, anyhow::Error>((v, s))
        }))
        .await
    }

    /// Erase the per-dealer contributions once the DKG share is persisted.
    async fn dkg_cleanup(&self, g: &PqDkgSession, my_idx: usize) {
        for v_addr in &g.vss_sessions {
            match self.chain.pq_vss(v_addr).await {
                Ok(v) => {
                    if let Ok(Some((label, name))) = self.vss_scratch_slot(&v, my_idx) {
                        if let Err(e) = self.store.delete_scratch(label, &name).await {
                            wlog!("pq: [vss {}] erase contribution: {:#}", short(v_addr), e);
                        }
                    }
                }
                Err(e) => wlog!("pq: [vss {}] read for cleanup: {:#}", short(v_addr), e),
            }
        }
        self.forget_vss(&g.vss_sessions);
    }

    fn forget_vss(&self, sessions: &[Addr]) {
        let mut d = self.dealings.lock().unwrap();
        for s in sessions {
            d.remove(s);
            self.backoff.forget_session(s);
        }
    }

    // ── pq_vss: recipient ACKs and dealer ───────────────────────────────────

    /// The VSS item (called only while the parent session still needs `v`): start the dealer item
    /// if this node deals `v`, then do this node's recipient positions. Marks `v` done once
    /// nothing is left for this node in it.
    async fn vss_step(self: &Arc<Self>, v: PqVssSession, ctx: VssCtx) -> Result<()> {
        if v.is_terminal() {
            self.forget_vss(&[v.addr]);
            self.mark_done(&v.addr, Role::Vss);
            return Ok(());
        }
        let dealer = v.s.dealer == self.me();
        if dealer {
            match ctx.seed {
                Some(src) => {
                    self.serve_src.lock().unwrap().insert(v.addr, src);
                    self.start_dealer(v.addr, src, ctx.attempt);
                }
                None => self.warn_once(format!("no-deal/{}", hex::encode(v.addr)), || {
                    format!("pq: [vss {}] not dealing: no seed to deal from (or no old share)", short(&v.addr))
                }),
            }
        }
        if self.recipient_step(&v).await && !dealer {
            self.mark_done(&v.addr, Role::Vss);
        }
        Ok(())
    }

    /// Every position of this node in `v`, concurrently ([`PqNode::ack_position`]). `true` once
    /// none needs anything more: each is ACKed or has no key, or the ACK phase is over (anything
    /// revealed is read from chain when it is needed).
    async fn recipient_step(&self, v: &PqVssSession) -> bool {
        let me = self.me();
        #[cfg(test)]
        if self.cfg.faults.withhold_acks_from_others && v.s.dealer != me {
            return true;
        }
        match v.s.state_code {
            VSS_STATE_RECIPIENT_ACK => {}
            VSS_STATE_DEALER_COMMIT => return false,
            _ => return true,
        }
        let positions = v.positions_of(&me);
        let results = join_all(positions.iter().map(|&p| self.ack_position(v, p))).await;
        let mut all = true;
        for (p, r) in positions.iter().zip(results) {
            match r {
                Ok(done) => all &= done,
                Err(e) => {
                    wlog!("pq: [vss {}] position {}: {:#}", short(&v.addr), p, e);
                    all = false;
                }
            }
        }
        all
    }

    /// Position `p` of this node in `v`: pull `ct_{j,p}` from the dealer unless it is stored,
    /// verify, store, ACK (protocols.md §9.6). `true` once nothing is left to do for it.
    async fn ack_position(&self, v: &PqVssSession, p: usize) -> Result<bool> {
        if v.s.share_holder_acks[p] {
            return Ok(true);
        }
        // A real read, not the manifest: an ACK must mean "stored". A NO_KEY position gets no
        // ciphertext and never ACKs.
        let Some((label, name)) = self.vss_scratch_slot(v, p)? else { return Ok(true) };
        let stored = self.store.get_scratch(label, &name).await?.is_some()
            || self
                .pull(&v.s.dealer, MsgKind::Dealing, &v.addr, p as u64, p as u64, |body| async move {
                    let share = self.verify_dealing(v, p, &body).await?;
                    self.store.put_scratch(label, &name, &pilvi::serialize_share(&share)).await
                })
                .await;
        if !stored {
            return Ok(false);
        }
        let position = match v.layout {
            VssLayout::Single { .. } => None,
            VssLayout::Dual { .. } => Some(p as u64),
        };
        self.chain.vss_ack(&v.addr, position).await.context("ACK")?;
        Ok(true)
    }

    async fn dealer_step(&self, v: &PqVssSession, src: SeedSource) -> Result<()> {
        match v.s.state_code {
            VSS_STATE_DEALER_COMMIT => {
                let d = self.dealing(v, src, true).await?;
                self.chain
                    .vss_commit(&v.addr, &d.dealing.commitments, &d.digests, &d.dealing.z_hash)
                    .await?;
                wlog!(
                    "pq: [vss {}] committed dealing ({} positions, backend {})",
                    short(&v.addr),
                    d.digests.len(),
                    self.vss.name()
                );
            }
            VSS_STATE_RECIPIENT_ACK => {
                let d = self.dealing(v, src, false).await?;
                if v.commitments32()? != d.dealing.commitments {
                    bail!("on-chain commitments differ from the regenerated dealing (seed lost or replaced?)");
                }
                // Recipients pull their ciphertexts (serve_dealing); nothing to send.
                let acks = &v.s.share_holder_acks;
                if acks.iter().any(|a| !a) && v.layout.reveal_allowed(acks) {
                    let now = self.chain.now_micros().await?;
                    let due = v
                        .s
                        .deal_time_micros
                        .saturating_add(ACK_WINDOW_MICROS)
                        .saturating_add(self.cfg.reveal_grace_micros);
                    if now > due {
                        self.reveal_path(v, &d).await?;
                    }
                }
            }
            VSS_STATE_DEALER_REVEAL => {
                let d = self.dealing(v, src, false).await?;
                self.reveal_path(v, &d).await?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Complaint path: upload z, then reveal every non-ACKer's opening; resumes from the on-chain
    /// progress. `pq_vss` takes z and each opening in chunks, in order (`element_start` must be
    /// what is already there), and an opening only after all of z, so z goes chunk by chunk and
    /// then the openings in parallel, each one chunk by chunk.
    async fn reveal_path(&self, v: &PqVssSession, d: &CachedDealing) -> Result<()> {
        self.upload_z(v, d).await?;
        let todo: Vec<usize> =
            (0..v.s.share_holder_acks.len()).filter(|&p| !v.s.share_holder_acks[p] && !v.s.reveal_verified[p]).collect();
        let results = join_all(todo.iter().map(|&p| self.reveal_opening(v, d, p))).await;
        let mut failed = Vec::new();
        for (p, r) in todo.iter().zip(results) {
            if let Err(e) = r {
                wlog!("pq: [vss {}] reveal position {}: {:#}", short(&v.addr), p, e);
                failed.push(*p);
            }
        }
        if !failed.is_empty() {
            bail!("positions {failed:?} not revealed yet");
        }
        Ok(())
    }

    /// Reveal path, step 1: z, chunk by chunk from what is already on chain. The first chunk
    /// closes the ACK window.
    async fn upload_z(&self, v: &PqVssSession, d: &CachedDealing) -> Result<()> {
        let z_len = v.layout.z_len();
        let mut up = if v.s.state_code == VSS_STATE_DEALER_REVEAL {
            self.chain.vss_num_z_uploaded(&v.addr).await? as usize
        } else {
            wlog!(
                "pq: [vss {}] reveal path: {} recipient(s) did not ACK",
                short(&v.addr),
                v.s.share_holder_acks.iter().filter(|a| !**a).count()
            );
            0
        };
        while up < z_len {
            let end = (up + MAX_ELEMENTS_PER_TX).min(z_len);
            self.chain
                .vss_upload_z(&v.addr, up as u64, &d.dealing.z[up..end])
                .await
                .context("on_dealer_upload_z")?;
            up = end;
        }
        Ok(())
    }

    /// Reveal path, step 2 for position `p`: its opening, chunk by chunk from what is already on
    /// chain.
    async fn reveal_opening(&self, v: &PqVssSession, d: &CachedDealing, p: usize) -> Result<()> {
        let r = self.vss.reveal(&Self::params(v), &d.dealing, p)?;
        let mut m = self.chain.vss_reveal_progress(&v.addr, p as u64).await? as usize;
        while m < r.elements.len() {
            let end = (m + MAX_ELEMENTS_PER_TX).min(r.elements.len());
            let salt: &[u8] = if m == 0 { &r.salt } else { &[] };
            self.chain
                .vss_reveal(&v.addr, p as u64, m as u64, salt, &r.elements[m..end])
                .await
                .context("on_dealer_reveal")?;
            m = end;
        }
        wlog!("pq: [vss {}] revealed position {}", short(&v.addr), p);
        Ok(())
    }

    /// The dealing for `v`, regenerated from `src` (module docs), with its ciphertexts; computed
    /// once for all concurrent callers. `create`: a missing `dkr_seed` may be sampled (only
    /// before the dealing is committed).
    async fn dealing(&self, v: &PqVssSession, src: SeedSource, create: bool) -> Result<Arc<CachedDealing>> {
        let cell = self.dealings.lock().unwrap().entry(v.addr).or_default().clone();
        cell.get_or_try_init(|| self.make_dealing(v, src, create)).await.cloned()
    }

    /// The seed `src` names (module docs). A `dkr_seed` is created under [`PqNode::seed_lock`].
    async fn dealing_source_seed(&self, src: SeedSource, create: bool) -> Result<Zeroizing<[u8; 32]>> {
        match src {
            SeedSource::Epoch(l) => self
                .store
                .get_epoch_seed(l)
                .await?
                .ok_or_else(|| anyhow!("no epoch seed for key label {l}: cannot (re)generate the dealing")),
            SeedSource::Dkr { old_label, attempt } => {
                let _creating = if create { Some(self.seed_lock.lock().await) } else { None };
                keys::dkr_seed(&self.store, old_label, attempt, create)
                    .await?
                    .ok_or_else(|| anyhow!("no dkr_seed of attempt {attempt}: cannot regenerate the committed dealing"))
            }
        }
    }

    /// [`PqNode::dealing`], computed. A `NO_KEY_EPOCH` position gets no ciphertext and a zero
    /// digest (the chain ignores it; the position can only be served by the reveal path).
    async fn make_dealing(&self, v: &PqVssSession, src: SeedSource, create: bool) -> Result<Arc<CachedDealing>> {
        let seed = self.dealing_source_seed(src, create).await?;
        let ds = keys::dealing_seed(&seed, &v.addr);
        let dealing = self.vss.deal(&Self::params(v), &ds)?;
        let n = v.s.share_holders.len();
        if dealing.commitments.len() != n || dealing.plaintexts.len() != n || dealing.eseeds.len() != n {
            bail!("VSS backend produced a dealing for the wrong number of positions");
        }
        let mut cts = Vec::with_capacity(n);
        let mut digests = Vec::with_capacity(n);
        for p in 0..n {
            let holder = &v.s.share_holders[p];
            let key_label = v.s.recipient_key_epochs[p];
            if key_label == NO_KEY_EPOCH {
                digests.push([0u8; 32]);
                cts.push(Vec::new());
                continue;
            }
            let ek = self
                .chain
                .share_key(holder, key_label)
                .await
                .with_context(|| format!("share key of {} label {}", addr_hex(holder), key_label))?;
            let ct = pke_xwing::encrypt_derand(
                &ek,
                &dealing.plaintexts[p],
                &keys::dealing_ad(&v.addr, p as u64),
                &dealing.eseeds[p],
            )?;
            let bytes = bcs::to_bytes(&pke::Ciphertext::XWing(ct))?;
            digests.push(wire::sha3(&bytes));
            cts.push(bytes);
        }
        Ok(Arc::new(CachedDealing { dealing, cts, digests }))
    }

    // ── DKR ─────────────────────────────────────────────────────────────────

    /// The DKR's old label: `key_epoch` of its `previous_session` (cached).
    async fn prev_label(&self, d_addr: &Addr, d: &PqDkrSession) -> Result<u64> {
        if let Some(l) = self.prev_labels.lock().unwrap().get(d_addr) {
            return Ok(*l);
        }
        let prev = &d.previous_session;
        let l = match self.chain.session_kind(prev).await? {
            SessionKind::PqDkg => self.chain.pq_dkg(prev).await?.key_epoch,
            SessionKind::PqDkr => self.chain.pq_dkr(prev).await?.key_epoch,
            SessionKind::Other => bail!("previous session {} is not a PQ session", addr_hex(prev)),
        };
        self.prev_labels.lock().unwrap().insert(*d_addr, l);
        Ok(l)
    }

    /// The `pq_dkr` item: touch; start the VSS items; after Q_ρ froze, start the old- and
    /// new-holder items.
    async fn dkr_step(self: &Arc<Self>, d_addr: &Addr) -> Result<()> {
        if self.is_done(d_addr, Role::OldHolder) && self.is_done(d_addr, Role::NewHolder) {
            return Ok(());
        }
        let d = self.chain.pq_dkr(d_addr).await?;
        if self.is_abandoned(d.key_epoch) {
            self.mark_done(d_addr, Role::OldHolder);
            self.mark_done(d_addr, Role::NewHolder);
            return Ok(());
        }
        let me = self.me();
        let old_i = d.current_nodes.iter().position(|a| *a == me);
        let new_k = d.new_nodes.iter().position(|a| *a == me);
        if old_i.is_none() {
            self.mark_done(d_addr, Role::OldHolder);
        }
        if new_k.is_none() {
            self.mark_done(d_addr, Role::NewHolder);
        }
        if old_i.is_none() && new_k.is_none() {
            return Ok(());
        }
        let old_label = self.prev_label(d_addr, &d).await?;
        self.note_dkr_sessions(d_addr, &d, old_label);
        if d.state_code == DKR_STATE_FAIL {
            wlog!("pq: [dkr {}] session failed", short(d_addr));
            self.mark_done(d_addr, Role::OldHolder);
            self.mark_done(d_addr, Role::NewHolder);
            return Ok(());
        }
        let d = self.dkr_dealing_phase(d_addr, d, old_i, old_label).await?;
        if dkr_dealing(d.state_code) || !d.frozen() {
            return Ok(());
        }
        self.dkr_frozen(d_addr, &d, old_i, new_k, old_label).await;
        Ok(())
    }

    /// DKR `d` after Q_ρ froze: erase what this node received in sessions outside Q_ρ (once),
    /// start the old-holder item (this node is old holder `old_i`) and the new-holder item (new
    /// holder `new_k`) unless they are done.
    async fn dkr_frozen(self: &Arc<Self>, d_addr: &Addr, d: &PqDkrSession, old_i: Option<usize>, new_k: Option<usize>, old_label: u64) {
        if !self.is_done(d_addr, Role::DkrCleanup) {
            self.dkr_cleanup_unused(d).await;
            self.mark_done(d_addr, Role::DkrCleanup);
        }
        if let Some(i) = old_i.filter(|_| !self.is_done(d_addr, Role::OldHolder)) {
            self.start_old_holder(*d_addr, d, i, old_label);
        }
        if let Some(k) = new_k.filter(|_| !self.is_done(d_addr, Role::NewHolder)) {
            self.start_new_holder(*d_addr, d, k, d.key_epoch);
        }
    }

    /// Record where the old-segment scratch of each dual session of `d` lives (under the DKR's
    /// old label) and the attempt its sessions belong to. Sessions appear one per touch, so this
    /// is refreshed after touching.
    fn note_dkr_sessions(&self, d_addr: &Addr, d: &PqDkrSession, old_label: u64) {
        {
            let mut m = self.vss_old_labels.lock().unwrap();
            for v in &d.vss_sessions {
                m.insert(*v, (old_label, d.key_epoch));
            }
        }
        self.note_sessions(d.key_epoch, std::iter::once(*d_addr).chain(d.vss_sessions.iter().copied()));
    }

    /// While the DKR's dealing phase runs: start the VSS items, touch, start the items of the
    /// sessions the touch created. Returns the session as last read.
    async fn dkr_dealing_phase(
        self: &Arc<Self>,
        d_addr: &Addr,
        mut d: PqDkrSession,
        old_i: Option<usize>,
        old_label: u64,
    ) -> Result<PqDkrSession> {
        if !dkr_dealing(d.state_code) {
            return Ok(d);
        }
        // A dealer (old holder) deals from the attempt's dkr_seed under the old label, and only if
        // it holds its old share (module docs).
        let seed = match old_i {
            Some(_) if self.has_share_from(&addr_hex(&d.original_session), old_label, &d.previous_session).await? => {
                Some(SeedSource::Dkr { old_label, attempt: d.key_epoch })
            }
            _ => None,
        };
        let ctx = VssCtx { attempt: d.key_epoch, seed };
        self.start_vss(&d.vss_sessions, ctx);
        let touch = self.should_touch(d.state_code == DKR_STATE_START_VSSS, old_i, d.current_nodes.len())
            || (old_i.is_some()
                && self.phase_expired(d.state_code == DKR_STATE_VSS_IN_PROGRESS, |now| d.dealing_phase_expired(now)).await);
        if !touch {
            return Ok(d);
        }
        let known = d.vss_sessions.len();
        match self.chain.touch_pq_dkr(d_addr).await {
            Ok(()) => d = self.chain.pq_dkr(d_addr).await?,
            Err(e) => wlog!("pq: [dkr {}] touch: {:#}", short(d_addr), e),
        }
        self.note_dkr_sessions(d_addr, &d, old_label);
        if dkr_dealing(d.state_code) {
            self.start_vss(d.vss_sessions.get(known..).unwrap_or_default(), ctx);
        }
        Ok(d)
    }

    /// After Q_ρ froze: erase what we received in dual sessions outside Q_ρ (cancelled masks).
    async fn dkr_cleanup_unused(&self, d: &PqDkrSession) {
        let me = self.me();
        for (j, v_addr) in d.vss_sessions.iter().enumerate() {
            if d.q_rho.contains(&(j as u64)) {
                continue;
            }
            if let Ok(v) = self.chain.pq_vss(v_addr).await {
                for p in v.positions_of(&me) {
                    if let Ok(Some((l, name))) = self.vss_scratch_slot(&v, p) {
                        let _ = self.store.delete_scratch(l, &name).await;
                    }
                }
            }
        }
        self.forget_vss(&d.vss_sessions);
    }

    /// The key label new holder `k` receives masked openings under: its pin in the attempt's key
    /// set (`new_key_epochs[k]`, the same in every dual session; sender and receiver both read it
    /// from chain).
    async fn opening_key_label(&self, d: &PqDkrSession, k: usize) -> Result<u64> {
        d.new_key_epochs.get(k).copied().ok_or_else(|| anyhow!("new holder {k} out of range"))
    }

    /// The old-holder item: once Q_ρ is frozen, prepare `y_i` so pulls are answered quickly (and
    /// log what is still missing). Serving itself is [`PqNode::serve_opening`].
    /// `old_label`: where `s_i` is stored (the DKR's old label).
    async fn old_holder_step(&self, d_addr: &Addr, d: &PqDkrSession, i: usize, old_label: u64) -> Result<()> {
        let acked = self.q_rho_acks(d, i).await?;
        let f = Self::old_fault_bound(d);
        if !may_serve_masked_opening(acked, f) {
            wlog!(
                "pq: [dkr {}] old holder {}: ACKed only {} of the {} Q_ρ sessions (needs f + 1 = {}), the others \
                 revealed a_j(β_{}) publicly, so y_{} could expose s_{}; withholding the masked opening",
                short(d_addr),
                i,
                acked,
                d.q_rho.len(),
                f + 1,
                i,
                i,
                i
            );
            self.mark_done(d_addr, Role::OldHolder);
            return Ok(());
        }
        if self.masked_opening(d_addr, d, i, old_label).await?.is_some() {
            self.mark_done(d_addr, Role::OldHolder);
        }
        Ok(())
    }

    /// f of the DKR's old committee.
    fn old_fault_bound(d: &PqDkrSession) -> usize {
        (d.current_threshold as usize).saturating_sub(1)
    }

    /// In how many Q_ρ sessions old position `i` ACKed. Every Q_ρ session succeeded, so each
    /// other one revealed position `i` publicly (reveals are only for non-ACKers).
    async fn q_rho_acks(&self, d: &PqDkrSession, i: usize) -> Result<usize> {
        let sessions = try_join_all(d.q_rho.iter().map(|&j| self.chain.pq_vss(&d.vss_sessions[j as usize]))).await?;
        Ok(sessions.iter().filter(|v| v.s.share_holder_acks.get(i).copied().unwrap_or(false)).count())
    }

    /// The VSS sessions of Q_ρ.
    fn q_rho_sessions(d: &PqDkrSession) -> Vec<Addr> {
        d.q_rho.iter().map(|&j| d.vss_sessions[j as usize]).collect()
    }

    /// y_i = s_i + ρ_i with ρ_i = Σ_{j∈Q_ρ} a_j(β_i), serialized (pilvi kind 0x03). ρ_i and
    /// s_i only live in this function; `None` while a Q_ρ contribution is still missing. `s_i` is
    /// read at `old_label`.
    async fn masked_opening(
        &self,
        d_addr: &Addr,
        d: &PqDkrSession,
        i: usize,
        old_label: u64,
    ) -> Result<Option<Arc<Zeroizing<Vec<u8>>>>> {
        if let Some(y) = self.masked.lock().unwrap().get(d_addr) {
            return Ok(Some(y.clone()));
        }
        let kid = addr_hex(&d.original_session);
        let prev = old_label;
        let raw = self
            .store
            .get_share(&kid, prev)
            .await?
            .ok_or_else(|| anyhow!("no share of {kid} at epoch label {prev}"))?;
        let (from, s_i) = decode_share_record(&raw)?;
        drop(raw);
        if from != d.previous_session {
            bail!(
                "stored share of {kid} at label {prev} was produced by {}, but this DKR reshares {}",
                addr_hex(&from),
                addr_hex(&d.previous_session)
            );
        }
        if s_i.index() as usize != i {
            bail!("stored share has index {} but this node is old holder {}", s_i.index(), i);
        }
        let mut a = Vec::with_capacity(d.q_rho.len());
        for (&j, (_, s)) in d.q_rho.iter().zip(self.received_shares(&Self::q_rho_sessions(d), i).await?) {
            let Some(s) = s else {
                self.warn_once(format!("dkr-a/{}/{}", hex::encode(d_addr), j), || {
                    format!("pq: [dkr {}] waiting for a_{}(β_{}) (not stored, not revealed)", short(d_addr), j, i)
                });
                return Ok(None);
            };
            a.push(s);
        }
        let rho = pilvi::aggregate(&a).map_err(|e| anyhow!("pilvi aggregate: {e}"))?;
        drop(a);
        let y = pilvi::masked_opening(&rho, &s_i).map_err(|e| anyhow!("pilvi masked_opening: {e}"))?;
        drop(rho);
        drop(s_i);
        #[cfg(test)]
        let y = if self.cfg.faults.corrupt_openings {
            pilvi::aggregate(&[y.clone(), y]).map_err(|e| anyhow!("{e}"))?
        } else {
            y
        };
        let bytes = Arc::new(Zeroizing::new(pilvi::serialize_masked_opening(&y)));
        self.masked.lock().unwrap().insert(*d_addr, bytes.clone());
        self.masked_src.lock().unwrap().insert(*d_addr, (old_label, kid));
        Ok(Some(bytes))
    }

    /// The signed, X-Wing-encrypted opening message to new holder `k` (cached per recipient).
    async fn opening_msg(&self, d_addr: &Addr, d: &PqDkrSession, y: &[u8], i: usize, k: usize) -> Result<Arc<Vec<u8>>> {
        if let Some(b) = self.opening_msgs.lock().unwrap().get(&(*d_addr, k as u64)) {
            return Ok(b.clone());
        }
        let to = d.new_nodes[k];
        let key_label = self.opening_key_label(d, k).await?;
        let ek = self.chain.share_key(&to, key_label).await?;
        let ct = pke_xwing::encrypt(&ek, y, &wire::opening_ad(d_addr, i as u64, k as u64))?;
        let ct_bytes = bcs::to_bytes(&pke::Ciphertext::XWing(ct))?;
        let msg = OpeningMsg::signed(&self.sk, *d_addr, self.me(), i as u64, to, k as u64, key_label, ct_bytes);
        let body = Arc::new(wire::encode(&msg));
        self.opening_msgs.lock().unwrap().insert((*d_addr, k as u64), body.clone());
        Ok(body)
    }

    /// The new-holder item: once Q_ρ is frozen, pull the masked openings, assemble and persist
    /// `s'_k = x − Σ_{j∈Q_ρ} b_j(β'_k)`, post the opening digest.
    async fn new_holder_step(&self, d_addr: &Addr, d: &PqDkrSession, k: usize, label: u64) -> Result<()> {
        let Some(open_label) = self.new_share_pending(d_addr, d, k, label).await? else { return Ok(()) };
        // Pull the masked openings still missing, from every old holder (protocols.md §9.6).
        self.pull_openings(d_addr, d, k, open_label).await;
        let Some((b, b_names)) = self.mask_shares(d_addr, d, k).await? else { return Ok(()) };
        let names = self.store.scratch_names(open_label, &opening_prefix(d_addr)).await;
        let Some(dec) = self.decode_openings(d_addr, d, open_label, &names).await? else { return Ok(()) };
        let b_sum = pilvi::aggregate(&b).map_err(|e| anyhow!("pilvi aggregate: {e}"))?;
        drop(b);
        let s_new = pilvi::assemble_new_share(&b_sum, &dec.x);
        let digest = pilvi::opening_digest(d_addr, &dec.x);
        drop(dec);
        drop(b_sum);
        if s_new.index() as usize != k {
            bail!("assembled share has index {} but this node is new holder {}", s_new.index(), k);
        }
        self.persist_new_share(d_addr, d, label, &s_new, &digest, names.len()).await?;
        drop(s_new);
        // Erase b_j(β'_k) and the received openings now that s'_k is persisted (x is gone).
        for (l, n) in &b_names {
            if let Err(e) = self.store.delete_scratch(*l, n).await {
                wlog!("pq: [dkr {}] erase {}: {:#}", short(d_addr), n, e);
            }
        }
        if let Err(e) = self.store.delete_scratch_many(open_label, &names).await {
            wlog!("pq: [dkr {}] erase openings: {:#}", short(d_addr), e);
        }
        self.backoff.forget_session(d_addr);
        if d.state_code == DKR_STATE_AWAIT_DIGESTS {
            self.chain.dkr_post_digest(d_addr, &digest).await?;
        }
        Ok(())
    }

    /// New holder `k`: `Some(label its openings are encrypted to)` while its new share is still
    /// to be assembled; otherwise finishes what is left (digest) and `None`.
    async fn new_share_pending(&self, d_addr: &Addr, d: &PqDkrSession, k: usize, label: u64) -> Result<Option<u64>> {
        if self.has_share_from(&addr_hex(&d.original_session), label, d_addr).await? {
            self.new_share_persisted(d_addr, d, k, label).await?;
            return Ok(None);
        }
        if d.new_holder_digests.get(k).is_some_and(|x| !x.is_empty()) {
            self.warn_once(format!("dkr-lost/{}", hex::encode(d_addr)), || {
                format!("pq: [dkr {}] digest posted but no new share in the store (store lost?)", short(d_addr))
            });
            self.mark_done(d_addr, Role::NewHolder);
            return Ok(None);
        }
        let open_label = self.opening_key_label(d, k).await?;
        if open_label == NO_KEY_EPOCH {
            wlog!(
                "pq: [dkr {}] new holder {} has no key in the attempt's key set: \
                 it receives no masked openings and sits this DKR out",
                short(d_addr),
                k
            );
            self.mark_done(d_addr, Role::NewHolder);
            return Ok(None);
        }
        Ok(Some(open_label))
    }

    /// New holder `k` whose new share is persisted: post the stored digest if that has not
    /// happened yet; once DONE, compare it with the agreed one; erase it.
    async fn new_share_persisted(&self, d_addr: &Addr, d: &PqDkrSession, k: usize, label: u64) -> Result<()> {
        let dname = digest_name(d_addr);
        let posted = d.new_holder_digests.get(k).is_some_and(|x| !x.is_empty());
        if !posted && d.state_code == DKR_STATE_AWAIT_DIGESTS {
            let dg = self
                .store
                .get_scratch(label, &dname)
                .await?
                .ok_or_else(|| anyhow!("new share persisted but its opening digest is missing"))?;
            let dg: [u8; 32] = dg.as_slice().try_into().map_err(|_| anyhow!("stored digest is not 32 bytes"))?;
            return self.chain.dkr_post_digest(d_addr, &dg).await;
        }
        if d.state_code == DKR_STATE_DONE {
            if let Some(dg) = self.store.get_scratch(label, &dname).await? {
                if dg.as_slice() != d.agreed_digest.as_slice() {
                    wlog!(
                        "pq: [dkr {}] WARNING: our opening digest differs from the agreed one; this node's new share is inconsistent",
                        short(d_addr)
                    );
                }
            }
        }
        if let Err(e) = self.store.delete_scratch(label, &dname).await {
            wlog!("pq: [dkr {}] erase digest: {:#}", short(d_addr), e);
        }
        self.mark_done(d_addr, Role::NewHolder);
        Ok(())
    }

    /// `b_j(β'_k)` for every j ∈ Q_ρ (read concurrently), with where each is stored; `None` while
    /// one is missing.
    #[allow(clippy::type_complexity)]
    async fn mask_shares(&self, d_addr: &Addr, d: &PqDkrSession, k: usize) -> Result<Option<(Vec<pilvi::Share>, Vec<(u64, String)>)>> {
        let pos = d.current_nodes.len() + k;
        let mut b = Vec::with_capacity(d.q_rho.len());
        let mut b_names = Vec::with_capacity(d.q_rho.len());
        for (&j, (v, s)) in d.q_rho.iter().zip(self.received_shares(&Self::q_rho_sessions(d), pos).await?) {
            let Some(s) = s else {
                self.warn_once(format!("dkr-b/{}/{}", hex::encode(d_addr), j), || {
                    format!("pq: [dkr {}] waiting for b_{}(β'_{}) (not stored, not revealed)", short(d_addr), j, k)
                });
                return Ok(None);
            };
            b.push(s);
            if let Some(slot) = self.vss_scratch_slot(&v, pos)? {
                b_names.push(slot);
            }
        }
        Ok(Some((b, b_names)))
    }

    /// RS-decode `x = r + ρ` from the masked openings stored under `names` (protocols.md §9.4).
    /// `None` while too few have arrived or they do not decode yet.
    async fn decode_openings(
        &self,
        d_addr: &Addr,
        d: &PqDkrSession,
        open_label: u64,
        names: &[String],
    ) -> Result<Option<pilvi::DecodedOpening>> {
        let (n_old, t) = (d.current_nodes.len(), d.current_threshold as usize);
        let f = t.saturating_sub(1);
        let mut ys = Vec::with_capacity(names.len());
        for name in names {
            if let Some(bytes) = self.store.get_scratch(open_label, name).await? {
                ys.push(pilvi::deserialize_masked_opening(&bytes).map_err(|e| anyhow!("stored opening: pilvi: {e}"))?);
            }
        }
        if ys.len() < t + f {
            return Ok(None);
        }
        let mut pi_seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(pi_seed.as_mut());
        let dec = match pilvi::decode_masked_openings(&ys, n_old, t, f, &pi_seed) {
            Ok(x) => x,
            Err(e) if ys.len() < n_old => {
                self.warn_once(format!("dkr-decode/{}/{}", hex::encode(d_addr), ys.len()), || {
                    format!("pq: [dkr {}] {} openings do not decode yet ({e}); waiting for more", short(d_addr), ys.len())
                });
                return Ok(None);
            }
            Err(e) => bail!("masked openings from all {} old holders do not decode: {e}", ys.len()),
        };
        if !dec.disagreeing.is_empty() {
            wlog!("pq: [dkr {}] masked openings from old slots {:?} disagree and were discarded", short(d_addr), dec.disagreeing);
        }
        Ok(Some(dec))
    }

    /// Persist new share `s_new` and its opening digest, digest first: if we crash after
    /// persisting the share, the digest is still there.
    async fn persist_new_share(
        &self,
        d_addr: &Addr,
        d: &PqDkrSession,
        label: u64,
        s_new: &pilvi::Share,
        digest: &[u8; 32],
        openings: usize,
    ) -> Result<()> {
        self.store.put_scratch(label, &digest_name(d_addr), digest).await?;
        self.store
            .put_share(&addr_hex(&d.original_session), label, &encode_share_record(d_addr, s_new))
            .await
            .context("persist new share")?;
        wlog!(
            "pq: [dkr {}] new share persisted (epoch label {}, {} openings, Q_rho {:?})",
            short(d_addr),
            label,
            openings,
            d.q_rho
        );
        Ok(())
    }

    /// New holder `k`: pull the masked opening of every old holder whose opening is not stored
    /// yet (stored under `open_label`, the key it was encrypted to), from all of them at once.
    async fn pull_openings(&self, d_addr: &Addr, d: &PqDkrSession, k: usize, open_label: u64) {
        join_all(d.current_nodes.iter().enumerate().map(|(i, old)| self.pull_opening(d_addr, d, k, open_label, i, old))).await;
    }

    /// [`PqNode::pull_openings`] for old holder `i`.
    async fn pull_opening(&self, d_addr: &Addr, d: &PqDkrSession, k: usize, open_label: u64, i: usize, old: &Addr) {
        let name = opening_name(d_addr, i as u64);
        match self.store.get_scratch(open_label, &name).await {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(e) => return wlog!("pq: [dkr {}] read stored opening {}: {:#}", short(d_addr), i, e),
        }
        self.pull(old, MsgKind::Opening, d_addr, i as u64, k as u64, |body| async move {
            let y = self.verify_opening(d_addr, d, i, k, open_label, &body).await?;
            self.store.put_scratch(open_label, &name, &y).await
        })
        .await;
    }

    // ── Checking pulled items ───────────────────────────────────────────────

    /// Check a pulled dealing for position `p` of `v` and decrypt and verify it: digest against
    /// the chain, X-Wing under the pinned key, Π_LA against the commitments and `z_hash`.
    async fn verify_dealing(&self, v: &PqVssSession, p: usize, body: &[u8]) -> Result<pilvi::Share> {
        let m = wire::decode_dealing(body)?;
        if m.vss_session != v.addr || m.position != p as u64 {
            bail!("dealing is for another session or position");
        }
        let pin = *v.s.recipient_key_epochs.get(p).ok_or_else(|| anyhow!("position {p} out of range"))?;
        if pin == NO_KEY_EPOCH {
            bail!("this position has no pinned key and receives no dealing");
        }
        if v.s.ct_digests.get(p).map(|d| d.as_slice()) != Some(&wire::sha3(&m.ct)[..]) {
            bail!("ciphertext digest does not match the on-chain ct_digest");
        }
        let ct = match bcs::from_bytes::<pke::Ciphertext>(&m.ct) {
            Ok(pke::Ciphertext::XWing(c)) => c,
            _ => bail!("not a BCS X-Wing ciphertext"),
        };
        let dk = keys::share_dk_for_label(&self.store, pin)
            .await?
            .ok_or_else(|| anyhow!("no epoch seed for key label {pin}"))?;
        let pt = Zeroizing::new(
            pke_xwing::decrypt(&dk, &ct, &keys::dealing_ad(&v.addr, m.position)).map_err(|e| anyhow!("decryption: {e:#}"))?,
        );
        let commitments = v.commitments32()?;
        let z_hash = v.z_hash32()?;
        let view = CommitView { commitments: &commitments, z_hash: &z_hash };
        self.vss.verify(&Self::params(v), p, &pt, &view).map_err(|e| anyhow!("VSS verification failed: {e:#}"))
    }

    /// Check a pulled masked opening from old holder `i` to this node (new holder `k`): sender
    /// signature against its on-chain key, sender and recipient positions, key label, X-Wing
    /// decryption, opening index. Returns the opening (pilvi kind 0x03 bytes).
    async fn verify_opening(
        &self,
        d_addr: &Addr,
        d: &PqDkrSession,
        i: usize,
        k: usize,
        open_label: u64,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let m = wire::decode_opening(body)?;
        let me = self.me();
        if m.dkr_session != *d_addr || m.sender_pos != i as u64 || m.recipient != me || m.recipient_pos != k as u64 {
            bail!("opening is for another session, sender slot or recipient");
        }
        if d.current_nodes.get(i) != Some(&m.sender) {
            bail!("sender is not the old holder at sender_pos");
        }
        if d.new_nodes.get(k) != Some(&me) {
            bail!("recipient_pos is not this node's new-committee index");
        }
        let auth = self.chain.auth_key(&m.sender).await.context("sender account")?;
        m.verify_signature(&auth)?;
        if m.recipient_key_epoch != open_label {
            bail!("opening encrypted to key label {} but the pinned label is {}", m.recipient_key_epoch, open_label);
        }
        let ct = match bcs::from_bytes::<pke::Ciphertext>(&m.ct) {
            Ok(pke::Ciphertext::XWing(c)) => c,
            _ => bail!("not a BCS X-Wing ciphertext"),
        };
        let dk = keys::share_dk_for_label(&self.store, open_label)
            .await?
            .ok_or_else(|| anyhow!("no epoch seed for key label {open_label}"))?;
        let pt = Zeroizing::new(
            pke_xwing::decrypt(&dk, &ct, &wire::opening_ad(d_addr, m.sender_pos, m.recipient_pos))
                .map_err(|e| anyhow!("decryption: {e:#}"))?,
        );
        let y = pilvi::deserialize_masked_opening(&pt).map_err(|e| anyhow!("masked opening: {e}"))?;
        if y.index() as usize != i {
            bail!("masked opening index does not match sender_pos");
        }
        Ok(pt)
    }

    #[cfg(test)]
    pub async fn verify_dealing_for_testing(&self, vss: &Addr, p: usize, body: &[u8]) -> Result<()> {
        let v = self.chain.pq_vss(vss).await?;
        self.verify_dealing(&v, p, body).await.map(|_| ())
    }

    #[cfg(test)]
    pub async fn verify_opening_for_testing(&self, d_addr: &Addr, i: usize, k: usize, body: &[u8]) -> Result<()> {
        let d = self.chain.pq_dkr(d_addr).await?;
        let label = self.opening_key_label(&d, k).await?;
        self.verify_opening(d_addr, &d, i, k, label, body).await.map(|_| ())
    }

    // ── Serving pulls ───────────────────────────────────────────────────────

    /// The requester's on-chain authentication key (cached for [`AUTH_KEY_CACHE_TTL`]).
    async fn requester_auth_key(&self, who: &Addr) -> Result<[u8; 32]> {
        if let Some((k, at)) = self.auth_keys.lock().unwrap().get(who) {
            if at.elapsed() < AUTH_KEY_CACHE_TTL {
                return Ok(*k);
            }
        }
        let k = self.chain.auth_key(who).await?;
        let mut m = self.auth_keys.lock().unwrap();
        if m.len() >= AUTH_KEY_CACHE_MAX {
            m.clear();
        }
        m.insert(*who, (k, Instant::now()));
        Ok(k)
    }

    /// Answer a pull request (module docs, wire-formats §11.8): decode, check it is for this node,
    /// check the requester's signature against its on-chain key, rate-limit per requester, then
    /// check the requester's position and serve.
    pub async fn serve(&self, body: &[u8]) -> ServeResult {
        let (kind, req) = wire::decode_pull_request(body).map_err(|e| rejected(format!("{e:#}")))?;
        if req.request.responder != self.me() {
            return Err(rejected("request is addressed to another node"));
        }
        let _slot = self.serve_slots.try_acquire().map_err(|_| not_ready("busy"))?;
        let auth = self
            .requester_auth_key(&req.request.requester)
            .await
            .map_err(|e| forbidden(format!("requester account: {e:#}")))?;
        req.verify_signature(&auth).map_err(|e| forbidden(format!("{e:#}")))?;
        if !self.limiter.allow(&req.request.requester) {
            return Err(ServeError::RateLimited);
        }
        self.serve_verified(kind, &req.request).await
    }

    /// [`PqNode::serve`] after the signature (or for this node's own pulls).
    async fn serve_verified(&self, kind: MsgKind, r: &PullRequest) -> ServeResult {
        match kind {
            MsgKind::Dealing => self.serve_dealing(r).await,
            MsgKind::Opening => self.serve_opening(r).await,
        }
    }

    /// `ct_{j,p}` of a session this node deals, to the holder of position `p` only.
    async fn serve_dealing(&self, r: &PullRequest) -> ServeResult {
        let v = self.chain.pq_vss(&r.session).await.map_err(|e| not_ready(format!("pq_vss session not readable: {e:#}")))?;
        if v.s.dealer != self.me() {
            return Err(rejected("this node is not the dealer of that session"));
        }
        let p = usize::try_from(r.requester_pos).map_err(rejected)?;
        if v.s.share_holders.get(p) != Some(&r.requester) {
            return Err(forbidden("the requester does not hold that position"));
        }
        match v.s.state_code {
            VSS_STATE_DEALER_COMMIT => return Err(not_ready("dealing not committed yet")),
            VSS_STATE_RECIPIENT_ACK | VSS_STATE_DEALER_REVEAL => {}
            _ => return Err(gone("session is over")),
        }
        if v.s.recipient_key_epochs[p] == NO_KEY_EPOCH {
            return Err(gone("this position has no pinned key and receives no dealing"));
        }
        #[cfg(test)]
        if self.cfg.faults.withhold_dealing_to == Some(p) {
            return Err(not_ready("withheld (test fault)"));
        }
        let attempt = self.session_attempts.lock().unwrap().get(&v.addr).copied();
        if attempt.is_some_and(|l| self.is_abandoned(l)) {
            return Err(gone("the transition attempt FAILED"));
        }
        let src = self.serve_src.lock().unwrap().get(&v.addr).copied().ok_or_else(|| not_ready("dealing not loaded yet"))?;
        let d = self.dealing(&v, src, false).await.map_err(internal)?;
        if v.commitments32().map_err(rejected)? != d.dealing.commitments {
            return Err(ServeError::Internal("on-chain commitments differ from the regenerated dealing".into()));
        }
        Ok(wire::encode(&DealingMsg { version: WIRE_VERSION, vss_session: v.addr, position: r.requester_pos, ct: d.cts[p].clone() }))
    }

    /// This node's masked opening (as old holder `i`) for new holder `k = requester_pos`, signed
    /// and encrypted to `k`'s pinned key. Served while the old share exists.
    async fn serve_opening(&self, r: &PullRequest) -> ServeResult {
        let d_addr = r.session;
        let d = self.chain.pq_dkr(&d_addr).await.map_err(|e| not_ready(format!("pq_dkr session not readable: {e:#}")))?;
        if self.is_abandoned(d.key_epoch) {
            return Err(gone("the transition attempt FAILED"));
        }
        let me = self.me();
        let i = d.current_nodes.iter().position(|a| *a == me).ok_or_else(|| rejected("this node is not an old holder"))?;
        let k = usize::try_from(r.requester_pos).map_err(rejected)?;
        if d.new_nodes.get(k) != Some(&r.requester) {
            return Err(forbidden("the requester is not the new holder at that index"));
        }
        if d.state_code == DKR_STATE_FAIL {
            return Err(gone("DKR session failed"));
        }
        if !d.frozen() {
            return Err(not_ready("Q_rho not frozen yet"));
        }
        let open_label = self.opening_key_label(&d, k).await.map_err(rejected)?;
        if open_label == NO_KEY_EPOCH {
            return Err(gone("this new holder has no key in the attempt's key set"));
        }
        let old_label = self.prev_label(&d_addr, &d).await.map_err(|e| not_ready(format!("{e:#}")))?;
        self.note_dkr_sessions(&d_addr, &d, old_label);
        // Serve until the old share is erased (protocols.md §9.4 step 3); then drop the caches.
        if !self.store.share_ids(old_label).await.contains(&addr_hex(&d.original_session)) {
            self.drop_opening_caches(&d_addr);
            return Err(gone("old share erased"));
        }
        let acked = self.q_rho_acks(&d, i).await.map_err(internal)?;
        let f = Self::old_fault_bound(&d);
        if !may_serve_masked_opening(acked, f) {
            return Err(gone(format!(
                "masked opening withheld: this old holder ACKed only {acked} of the {} Q_rho sessions (needs f + 1 = {})",
                d.q_rho.len(),
                f + 1
            )));
        }
        #[cfg(test)]
        if self.cfg.faults.withhold_openings {
            return Err(not_ready("withheld (test fault)"));
        }
        let y = self
            .masked_opening(&d_addr, &d, i, old_label)
            .await
            .map_err(internal)?
            .ok_or_else(|| not_ready("a Q_rho contribution is still missing"))?;
        let body = self.opening_msg(&d_addr, &d, &y, i, k).await.map_err(internal)?;
        Ok(body.to_vec())
    }
}

#[async_trait::async_trait]
impl PqServe for PqNode {
    async fn serve(&self, request: &[u8]) -> ServeResult {
        PqNode::serve(self, request).await
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn share_record_round_trip() {
        let poly = pilvi::DualPolynomial::from_seed(&[1u8; 32], 2, 1).unwrap();
        let s = poly.eval_old(3).unwrap();
        let rec = encode_share_record(&[7u8; 32], &s);
        assert_eq!(share_record_session(&rec), Some([7u8; 32]));
        let (sess, back) = decode_share_record(&rec).unwrap();
        assert_eq!(sess, [7u8; 32]);
        assert!(back.ct_eq(&s));
        assert!(decode_share_record(&rec[..20]).is_err());
        let mut bad = rec.to_vec();
        bad[0] = 9;
        assert!(decode_share_record(&bad).is_err());
    }

    #[test]
    fn masked_opening_needs_f_plus_one_acked_q_rho_sessions() {
        // n = 4, f = 1: Q_ρ has 3 or 4 sessions. The attack case: revealed in the malicious
        // dealer's session only, ACKed the 3 honest ones: serves.
        assert!(may_serve_masked_opening(3, 1));
        assert!(may_serve_masked_opening(2, 1));
        assert!(!may_serve_masked_opening(1, 1)); // could be the one malicious dealer
        assert!(!may_serve_masked_opening(0, 1)); // NO_KEY / offline: revealed everywhere
        // n = 20, f = 6: an online honest node ACKs at least n − f = 14 honest dealings.
        assert!(may_serve_masked_opening(14, 6));
        assert!(may_serve_masked_opening(7, 6));
        assert!(!may_serve_masked_opening(6, 6));
    }

    #[test]
    fn scratch_names_are_valid_store_keys() {
        let a = [0xabu8; 32];
        for n in [
            vss_name(&a, 39),
            old_vss_name(u64::MAX - 1, &a, 39),
            opening_name(&a, 19),
            digest_name(&a),
            attempt_session_name(7),
            keys::dkr_seed_name(7),
        ] {
            ace_state_store::validate_key(&format!("v1/e/{:020}/x/{}", u64::MAX, n)).unwrap();
        }
        assert!(opening_name(&a, 3).starts_with(&opening_prefix(&a)));
        assert!(old_vss_name(7, &a, 0).starts_with(&keys::attempt_prefix(7)));
        assert!(!old_vss_name(70, &a, 0).starts_with(&keys::attempt_prefix(7)));
    }
}
