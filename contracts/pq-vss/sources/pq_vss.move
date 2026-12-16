// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Post-quantum VSS session: k-batched Π_LA hash-commitment VSS over R_q, run per CRT slot.
/// See docs/auditor/protocols.md §9.1-§9.2. No `group::Element` anywhere.
///
/// Shares never touch the chain. The dealer sends `ct_k = X-Wing.Enc(epk_k, opening_k)` and the
/// public Π_LA polynomial `z` to recipient k point-to-point. On chain go only:
/// - the dealer contribution (`DealerContributionPq0`, one transaction): per-recipient hash
///   commitments `c_k`, per-recipient ciphertext digests `SHA3-256(ct_k)`, and `z_hash`, a
///   32-byte hash of `z` ("z by hash", docs/auditor/protocols.md §9.1). Every recipient checks the
///   `z` it received against `z_hash` before ACKing;
/// - ACKs ("I verified and durably stored my share");
/// - on complaint (missing ACK): first `z` itself (t R_q elements, or t + t' - 1 in a dual
///   session, ~10 KB each, uploaded once per session in chunks because of the 64 KB transaction
///   limit), which the chain checks against
///   `z_hash`; then a public reveal of each non-ACKer's opening, chunked over many transactions,
///   which the chain verifies against `c_k` and `z`.
/// A dealer that does not complete is simply never `completed()`, so `pq_dkg` / `pq_dkr` leave
/// it out of the qualified set Q.
///
/// ## Timing and the network model
///
/// The PQ protocols assume a synchronous network: an honest recipient fetches, verifies and ACKs
/// its share within `ACK_WINDOW_MICROS` of the dealer's commit, and an honest dealer finishes its
/// session (commit, then the reveal path for non-ACKers) within `DEALING_PHASE_MICROS` of the
/// start of `pq_dkg` / `pq_dkr`'s dealing phase. An honest node that misses the ACK window counts
/// toward the tolerated faults f: its opening may be revealed publicly. The window is 5 minutes
/// and the dealing phase 20 minutes, enough for a node restart or an RPC outage of a few
/// minutes (reasoning at the constants). They cost time only when a node really is offline or
/// misbehaving: when everyone ACKs, a session succeeds at once.
///
/// `pq_dkg` and `pq_dkr` use one rule to close their dealing phase over their sessions (one per
/// dealer of a committee of n, f = floor((n-1)/3)), `dealing_phase_result`:
/// - DONE once at least n - f sessions succeeded and either no session is still open (each
///   succeeded, failed or was cancelled) or the phase deadline passed. The qualified set is
///   every successful session; the caller cancels the ones still open.
/// - FAIL once fewer than n - f sessions can still succeed, or at the deadline with fewer than
///   n - f successes.
/// Under synchrony every honest dealer's session succeeds (at most f recipients are faulty and
/// they can always be revealed), so at least n - f succeed; fewer means the model was violated
/// in this attempt, and the epoch change rolls back and retries. The check does not catch every
/// violation: an honest node that missed the ACK window may be revealed while every session
/// still succeeds.
///
/// ## Recipient keys
///
/// A session pins one `pq_share_key` key per position at creation (`recipient_keys`): `some(ec)`
/// names the key `(share_holders[k], ec)`, `none` means the holder has no key. `new_session` and
/// `new_dual_session` pin each holder's latest key (direct use and tests).
/// `new_session_with_pins` (used by `pq_dkg`) and `new_dual_session_with_pins` (used by `pq_dkr`)
/// take the pins from the epoch-change attempt's key set (`KeySet`, recorded by
/// `ace::epoch_change` when AWAIT_KEYS ends): a holder's pin is the attempt's epoch-change id if
/// it registered a key for exactly that epoch change before AWAIT_KEYS ended, and `none`
/// otherwise; later registrations are ignored. A `none` position gets no ciphertext (its ct digest
/// is ignored) and cannot ACK, so its opening goes through the reveal path and counts toward the
/// reveal cap f (per segment).
///
/// ## Threshold
///
/// Derived from the number of recipients n, never configured: f = floor((n-1)/3), t = f+1.
/// n must be in [MIN_COMMITTEE_SIZE, MAX_COMMITTEE_SIZE] = [4, 20], so t is in [2, 7].
///
/// ## Wire formats (docs/auditor/wire-formats.md §11; must match the off-chain implementation)
///
/// - R_q element: see `ace::pq_rq` (1280 little-endian u64 limbs, coefficient form, canonical).
/// - Opening for recipient k (0-based position in `share_holders`, evaluation point
///   beta_k = zeta_32^k = X^(16k)): OPENING_ELEMENTS = 55 elements
///   e_0..e_53 = f^(1)(beta_k)..f^(54)(beta_k) (the module-rank-54 secret vector), e_54 = r(beta_k),
///   plus a 32-byte salt gamma_k.
/// - leaf_m = SHA3-256(BCS(e_m)) (BCS of `vector<u64>`: ULEB128(1280) || limbs as u64 LE).
/// - c_k = SHA3-256("ACE-PQVSS-v1/commit" || BCS(session_addr) || BCS(k: u64) || gamma_k
///                  || leaf_0 || ... || leaf_54).
///   The two-level hash lets the chain verify a reveal chunk by chunk (no incremental SHA3 in Move).
/// - challenge_seed = SHA3-256("ACE-PQVSS-v1/challenge" || BCS(session_addr) || c_0 || ... || c_{n-1}).
/// - d_m = u256 from SHA3-256(challenge_seed || BCS(m: u64)) read as little-endian, m in 0..54.
///   d_m < 2^256 < q. The r term has coefficient 1.
/// - z = r + sum_{m<54} d_m f^(m+1), coefficient-wise (scalar times ring element), so
///   z(beta_k) = e_54 + sum_{m<54} d_m e_m is exactly what recipient k (and, on reveal, the chain)
///   checks. A scalar d_m acts as the same challenge in every CRT slot, which is the per-slot
///   k-batched Π_LA relation.
/// - ct digest = SHA3-256(BCS(pke::Ciphertext)) of the X-Wing ciphertext the dealer sends.
/// - z_hash = SHA3-256("ACE-PQVSS-v1/z-hash" || BCS(session_addr) || BCS(z)), with z the
///   `vector<vector<u64>>` of all t (dual: t + t' - 1) canonical elements, z_0 first. The challenge
///   depends only on the commitments, so it does not change.
///
/// ## Dual (two-segment) sessions, used by `pq_dkr` (Option C, mask-and-open resharing)
///
/// `new_dual_session(caller, dealer, old_holders, new_holders)` deals one secret vector rho to two
/// committees at once: polynomials a^(m) (degree <= t-1) toward the n old holders and b^(m)
/// (degree <= t'-1) toward the n' new holders, with a^(m)(0) = b^(m)(0). t and t' are derived
/// from n and n' separately. The pair is one codeword of the linear code C_dual of dimension
/// t + t' - 1, and Π_LA runs over C_dual unchanged:
/// - Positions are global: old holder i is position p = i, new holder k is position p = n + k.
///   `share_holders` = old_holders ++ new_holders. The same address may appear once in each
///   segment (duplicates within a segment are rejected); it then holds two positions and ACKs
///   each with `on_share_holder_ack_at`.
/// - Evaluation points restart per segment: position i uses beta_i, position n + k uses beta_k.
/// - c_p uses the single-mode commitment format with k := p (global position).
/// - challenge_seed = SHA3-256("ACE-PQVSS-v1/dual-challenge" || BCS(session_addr) || BCS(n: u64)
///                    || BCS(n': u64) || BCS(t: u64) || BCS(t': u64) || c_0 || ... || c_{n+n'-1}).
///   d_m is derived from the seed exactly as in single mode.
/// - z has t + t' - 1 elements laid out [z_0, za_1..za_{t-1}, zb_1..zb_{t'-1}]. Position i is
///   checked against (z_0, za_1..za_{t-1})(beta_i); position n + k against
///   (z_0, zb_1..zb_{t'-1})(beta_k). The shared z_0 is what enforces a(0) = b(0).
/// - The reveal cap holds per segment: the first reveal needs at most f non-ACKers among the old
///   positions and at most f' among the new positions (every non-ACKer must be revealed, so
///   non-ACKers count toward the cap). Success needs every position of both segments ACKed or
///   verified.
/// - `cancel` (creator only) moves an unfinished session to CANCELLED; it then accepts nothing.
///   `pq_dkr` cancels the dual sessions still open when its dealing phase closes.
/// Single-mode sessions (`new_session`, used by `pq_dkg`) have no `DualSegments`; their
/// commitments, challenge, ACK and reveal checks are as described above.
module ace::pq_vss {
    use std::bcs;
    use std::error;
    use std::hash::sha3_256;
    use std::option::{Self, Option};
    use std::signer::address_of;
    use std::vector::range;
    use aptos_framework::event;
    use aptos_framework::object::{Self, ExtendRef};
    use aptos_framework::timestamp;
    use aptos_std::from_bcs;
    use aptos_std::table::{Self, Table};
    use ace::pq_rq;
    use ace::pq_share_key;

    // ── Error codes ──────────────────────────────────────────────────────────

    const E_INVALID_COMMITTEE_SIZE: u64 = 1;
    const E_DUPLICATE_SHARE_HOLDER: u64 = 2;
    const E_RECIPIENT_HAS_NO_SHARE_KEY: u64 = 3;
    const E_ONLY_DEALER_CAN_DO_THIS: u64 = 4;
    const E_WRONG_STATE: u64 = 5;
    const E_INVALID_CONTRIBUTION: u64 = 6;
    const E_RECIPIENT_NOT_FOUND: u64 = 7;
    const E_ALREADY_ACKED: u64 = 8;
    const E_TOO_EARLY_TO_REVEAL: u64 = 9;
    const E_NOT_ENOUGH_ACKS: u64 = 10;
    const E_NOTHING_TO_REVEAL: u64 = 11;
    const E_INVALID_REVEAL_CHUNK: u64 = 12;
    const E_NOT_COMPLETED: u64 = 13;
    /// Dual sessions must ACK a position (`on_share_holder_ack_at`); an address may hold two.
    const E_POSITION_REQUIRED: u64 = 14;
    const E_ONLY_CREATOR_CAN_CANCEL: u64 = 15;
    /// A reveal needs all of z uploaded (and matching z_hash) first.
    const E_Z_NOT_UPLOADED: u64 = 16;
    const E_INVALID_Z_CHUNK: u64 = 17;
    /// The position has no key pinned (`none`): it received no ciphertext.
    const E_NO_KEY_PINNED: u64 = 18;
    /// The pin vector does not match the holders (or a key set names epoch change `@0x0`).
    const E_INVALID_PINS: u64 = 19;

    // ── Protocol constants ───────────────────────────────────────────────────

    const MIN_COMMITTEE_SIZE: u64 = 4;
    /// K = 32 evaluation points, of which at most 20 are used (pilvi SPEC.md §1).
    const MAX_COMMITTEE_SIZE: u64 = 20;
    /// Module rank n of the PRF key r in R_q^n (pilvi SPEC.md §1).
    const MODULE_RANK: u64 = 54;
    /// Elements in one opening: MODULE_RANK secret components + the Π_LA mask r(beta_k).
    const OPENING_ELEMENTS: u64 = 55;
    /// Max R_q elements per transaction: 5 * 10242 B = 51210 B, under the 64 KB tx limit.
    const MAX_ELEMENTS_PER_TX: u64 = 5;
    const SALT_BYTES: u64 = 32;
    const DIGEST_BYTES: u64 = 32;

    /// How long recipients have to ACK after the dealer's commit before the dealer may take the
    /// reveal path: the synchrony bound of the network model (module docs). v5's BLS `vss` keeps
    /// its own `ACK_WINDOW_MICROS`.
    ///
    /// 5 minutes. The worker works on all its sessions at once and sends its ACKs concurrently,
    /// up to 16 transactions in flight, each waiting for its commit (about 1-2 s on mainnet). At
    /// n = 20 a node in both committees of a DKR sends up to 40 ACKs per PQ secret, so k PQ
    /// secrets in one transition take ceil(40k / 16) rounds of commits (3 for one secret). A
    /// dealer's reveal-path transactions have a budget of their own and never hold up its ACKs.
    /// The rest of the window covers a node restart or an RPC outage of a few minutes.
    const ACK_WINDOW_MICROS: u64 = 300_000_000;

    /// Length of the dealing phase of `pq_dkg` / `pq_dkr`, from the moment all its VSS sessions
    /// exist (`dealing_phase_result`): 20 minutes. Worst case for an honest dealer: its commit
    /// delayed by its own restart (up to about 5 minutes), the 5-minute ACK window, the worker's
    /// 20 s reveal grace, then the reveal path: z (at most 3 transactions, in order), then up to
    /// f reveals per segment of 11 transactions each (each in order, the reveals in parallel).
    /// A dual session at n = n' = 20 has up to 135 such transactions; with the worker's 8
    /// reveal-path transactions in flight that is about 3 + ceil(132 / 8) = 20 rounds of commits,
    /// under a minute at 1-2 s per commit, and about 3 + ceil(132k / 8) rounds when a node
    /// reveals in k sessions at once. That is about 11 minutes for one session; the rest is
    /// margin. A whole transition then takes at worst about 35 minutes (the epoch change's
    /// 10-minute key wait, this phase, a few minutes for masked openings and digests), inside
    /// its 1-hour deadline.
    const DEALING_PHASE_MICROS: u64 = 1_200_000_000;

    const STATE__DEALER_COMMIT: u8 = 0;
    // Code 1 (DEALER_POST_Z) is retired: z is no longer posted on chain in the normal path.
    const STATE__RECIPIENT_ACK: u8 = 2;
    const STATE__DEALER_REVEAL: u8 = 3;
    const STATE__SUCCESS: u8 = 4;
    const STATE__FAILED: u8 = 5;
    /// Terminal: the creator cancelled the session before it finished (sessions still open when
    /// `pq_dkg` / `pq_dkr` close their dealing phase, or when the attempt FAILED).
    const STATE__CANCELLED: u8 = 6;

    const DOMAIN_COMMIT: vector<u8> = b"ACE-PQVSS-v1/commit";
    const DOMAIN_CHALLENGE: vector<u8> = b"ACE-PQVSS-v1/challenge";
    const DOMAIN_DUAL_CHALLENGE: vector<u8> = b"ACE-PQVSS-v1/dual-challenge";
    const DOMAIN_Z_HASH: vector<u8> = b"ACE-PQVSS-v1/z-hash";

    // ── On-chain session state ───────────────────────────────────────────────

    /// Small, frequently read session state. In a dual session the per-position vectors
    /// (`share_holders`, `recipient_keys`, `commitments`, `ct_digests`, `share_holder_acks`,
    /// `reveal_verified`) have n + n' entries, old segment first, and `threshold` is the old t.
    struct Session has key {
        dealer: address,
        share_holders: vector<address>,
        /// Derived: floor((n-1)/3) + 1.
        threshold: u64,
        /// Epoch change of share_holders[k]'s `pq_share_key` key pinned at session creation; the
        /// dealer encrypts ct_k to `pq_share_key::get_key(share_holders[k], ec)` where
        /// `recipient_keys[k] = some(ec)`. `none`: no key in the key set, no ciphertext, no ACK
        /// (see "Recipient keys").
        recipient_keys: vector<Option<address>>,
        state_code: u8,
        /// When the dealer committed (ACK window start).
        deal_time_micros: u64,
        /// c_k, 32 bytes each. Empty until the dealer commits.
        commitments: vector<vector<u8>>,
        /// SHA3-256 of ct_k, 32 bytes each. Empty until the dealer commits.
        ct_digests: vector<vector<u8>>,
        challenge_seed: vector<u8>,
        /// SHA3-256 commitment to z (see module docs). Empty until the dealer commits.
        z_hash: vector<u8>,
        share_holder_acks: vector<bool>,
        /// reveal_verified[k]: the opening for k was publicly revealed and verified.
        reveal_verified: vector<bool>,
    }

    /// The public Π_LA polynomial z (t R_q elements, or t + t' - 1 in a dual session, ~10 KB
    /// each) as uploaded on the reveal path.
    /// Empty unless a recipient failed to ACK. Kept apart from `Session` so polling `completed()`
    /// does not load it.
    struct PublicPolynomial has key {
        z: vector<vector<u64>>,
    }

    struct SignerStore has key {
        extend_ref: ExtendRef,
    }

    /// Present only on dual sessions, next to `Session`.
    struct DualSegments has key {
        /// n: positions [0, n) are the old segment, [n, n + n') the new segment.
        old_size: u64,
        /// t' = derived_threshold(n'). (`Session.threshold` holds t.)
        new_threshold: u64,
    }

    /// Verification progress of one recipient's reveal.
    struct RevealProgress has store, drop {
        next_element: u64,
        salt: vector<u8>,
        /// leaf_0 || leaf_1 || ... (32 bytes each) of the elements received so far.
        leaves: vector<u8>,
        /// sum_m d_m e_m over the elements received so far (d_54 = 1).
        acc: vector<u64>,
    }

    /// Created on the first reveal. Revealed elements are stored so a recipient that missed
    /// the point-to-point delivery can read its share from chain state.
    struct RevealStore has key {
        progress: Table<u64, RevealProgress>,
        /// key = recipient_idx * OPENING_ELEMENTS + element_idx.
        elements: Table<u64, vector<u64>>,
        salts: Table<u64, vector<u8>>,
    }

    #[event]
    struct SessionCreated has drop, store {
        session_addr: address,
    }

    /// An epoch-change attempt's key set (docs/auditor/protocols.md §9.5, "Key set"), recorded
    /// by `ace::epoch_change` when AWAIT_KEYS ends: `has_key[i]` is true iff `nodes[i]` had a key
    /// registered for exactly `epoch_change` (the attempt's epoch-change id) at that moment.
    /// Every PQ sub-session of the attempt pins from it.
    struct KeySet has copy, drop, store {
        epoch_change: address,
        nodes: vector<address>,
        has_key: vector<bool>,
    }

    // ── Threshold policy ─────────────────────────────────────────────────────

    #[view]
    public fun min_committee_size(): u64 { MIN_COMMITTEE_SIZE }

    #[view]
    public fun max_committee_size(): u64 { MAX_COMMITTEE_SIZE }

    /// True iff a committee of `n` nodes may hold a PQ secret.
    public fun committee_size_supported(n: u64): bool {
        n >= MIN_COMMITTEE_SIZE && n <= MAX_COMMITTEE_SIZE
    }

    #[view]
    /// Derived threshold t = floor((n-1)/3) + 1 for a PQ committee of n nodes.
    public fun derived_threshold(n: u64): u64 {
        assert!(committee_size_supported(n), error::invalid_argument(E_INVALID_COMMITTEE_SIZE));
        (n - 1) / 3 + 1
    }

    #[view]
    /// Tolerated faults f = floor((n-1)/3).
    public fun derived_fault_bound(n: u64): u64 {
        derived_threshold(n) - 1
    }

    // ── Session creation ─────────────────────────────────────────────────────

    /// Create a session where `dealer` shares toward `share_holders`. The threshold is derived
    /// from `share_holders.length()`. Every share holder needs a registered `pq_share_key`; its
    /// latest key is pinned.
    public fun new_session(caller: &signer, dealer: address, share_holders: vector<address>): address {
        let pins = latest_keys(&share_holders);
        new_session_with_pins(caller, dealer, share_holders, pins)
    }

    /// `new_session` with explicit pins (one per holder, from the attempt's `KeySet`):
    /// `none` means no ciphertext, no ACK, reveal path. Used by `pq_dkg`.
    public fun new_session_with_pins(
        caller: &signer,
        dealer: address,
        share_holders: vector<address>,
        pins: vector<Option<address>>,
    ): address {
        let threshold = derived_threshold(share_holders.length());
        assert_no_duplicates(&share_holders);
        assert!(pins.length() == share_holders.length(), error::invalid_argument(E_INVALID_PINS));
        let (session_addr, _) = create_session(caller, dealer, share_holders, threshold, pins);
        session_addr
    }

    /// Create a dual session (see module docs): `dealer` deals rho to `old_holders` (threshold
    /// t derived from n) and to `new_holders` (threshold t' derived from n') with a shared
    /// constant term. Both committee sizes must be in [4, 20]. An address may be in both lists.
    /// Pins every holder's latest key (each needs one).
    public fun new_dual_session(
        caller: &signer,
        dealer: address,
        old_holders: vector<address>,
        new_holders: vector<address>,
    ): address {
        let all = old_holders;
        all.append(new_holders);
        let pins = latest_keys(&all);
        create_dual(caller, dealer, old_holders, new_holders, pins)
    }

    /// `new_dual_session` with explicit pins (old segment first, from the attempt's `KeySet`).
    /// Used by `pq_dkr`.
    public fun new_dual_session_with_pins(
        caller: &signer,
        dealer: address,
        old_holders: vector<address>,
        new_holders: vector<address>,
        pins: vector<Option<address>>,
    ): address {
        assert!(pins.length() == old_holders.length() + new_holders.length(), error::invalid_argument(E_INVALID_PINS));
        create_dual(caller, dealer, old_holders, new_holders, pins)
    }

    // ── Key sets ─────────────────────────────────────────────────────────────

    /// Snapshot `key_set_snapshot(epoch_change, nodes)`: for each node, whether it holds a
    /// `pq_share_key` registered for exactly `epoch_change`. `@0x0` (no attempt) is rejected.
    public fun key_set_snapshot(epoch_change: address, nodes: vector<address>): KeySet {
        assert!(epoch_change != @0x0, error::invalid_argument(E_INVALID_PINS));
        let has_key = nodes.map_ref(|n| pq_share_key::has_key_for(*n, epoch_change));
        KeySet { epoch_change, nodes, has_key }
    }

    /// An empty key set for `epoch_change` (every lookup gives `none`).
    public fun empty_key_set(epoch_change: address): KeySet {
        assert!(epoch_change != @0x0, error::invalid_argument(E_INVALID_PINS));
        KeySet { epoch_change, nodes: vector[], has_key: vector[] }
    }

    /// The epoch-change id of a key set.
    public fun key_set_epoch_change(set: &KeySet): address {
        set.epoch_change
    }

    /// The pin of each of `holders` in `set`: `some(epoch_change)` if it has a key in the set,
    /// `none` if absent or without a key.
    public fun key_set_pins(set: &KeySet, holders: &vector<address>): vector<Option<address>> {
        holders.map_ref(|h| {
            let (found, i) = set.nodes.index_of(h);
            if (found && set.has_key[i]) option::some(set.epoch_change) else option::none()
        })
    }

    /// Number of `nodes` that have a key in `set`.
    public fun key_set_count(set: &KeySet, nodes: &vector<address>): u64 {
        key_set_pins(set, nodes).filter(|p| p.is_some()).length()
    }

    /// (epoch_change, nodes, has_key) of a key set.
    public fun key_set_fields(set: &KeySet): (address, vector<address>, vector<bool>) {
        (set.epoch_change, set.nodes, set.has_key)
    }

    fun latest_keys(holders: &vector<address>): vector<Option<address>> {
        holders.map_ref(|holder| {
            assert!(pq_share_key::has_key(*holder), error::invalid_argument(E_RECIPIENT_HAS_NO_SHARE_KEY));
            option::some(pq_share_key::latest_epoch_change(*holder))
        })
    }

    fun create_dual(
        caller: &signer,
        dealer: address,
        old_holders: vector<address>,
        new_holders: vector<address>,
        pins: vector<Option<address>>,
    ): address {
        let old_size = old_holders.length();
        let threshold = derived_threshold(old_size);
        let new_threshold = derived_threshold(new_holders.length());
        assert_no_duplicates(&old_holders);
        assert_no_duplicates(&new_holders);
        let share_holders = old_holders;
        share_holders.append(new_holders);
        let (session_addr, object_signer) = create_session(caller, dealer, share_holders, threshold, pins);
        move_to(&object_signer, DualSegments { old_size, new_threshold });
        session_addr
    }

    fun assert_no_duplicates(holders: &vector<address>) {
        let n = holders.length();
        range(0, n).for_each(|i| {
            range(i + 1, n).for_each(|j| {
                assert!(holders[i] != holders[j], error::invalid_argument(E_DUPLICATE_SHARE_HOLDER));
            });
        });
    }

    fun create_session(
        caller: &signer,
        dealer: address,
        share_holders: vector<address>,
        threshold: u64,
        recipient_keys: vector<Option<address>>,
    ): (address, signer) {
        let n = share_holders.length();
        let object_ref = object::create_sticky_object(address_of(caller));
        let object_signer = object_ref.generate_signer();
        let extend_ref = object_ref.generate_extend_ref();
        let session_addr = object_ref.address_from_constructor_ref();
        move_to(&object_signer, Session {
            dealer,
            share_holders,
            threshold,
            recipient_keys,
            state_code: STATE__DEALER_COMMIT,
            deal_time_micros: 0,
            commitments: vector[],
            ct_digests: vector[],
            challenge_seed: vector[],
            z_hash: vector[],
            share_holder_acks: range(0, n).map(|_| false),
            reveal_verified: range(0, n).map(|_| false),
        });
        move_to(&object_signer, PublicPolynomial { z: vector[] });
        move_to(&object_signer, SignerStore { extend_ref });
        event::emit(SessionCreated { session_addr });
        (session_addr, object_signer)
    }

    /// Creator (the `caller` of `new_session` / `new_dual_session`) only. Moves an unfinished
    /// session to CANCELLED, after which every dealer and recipient call aborts. No-op on a
    /// session that already succeeded, failed or was cancelled.
    public fun cancel(caller: &signer, session_addr: address) acquires Session {
        assert!(
            object::is_owner(object::address_to_object<Session>(session_addr), address_of(caller)),
            error::permission_denied(E_ONLY_CREATOR_CAN_CANCEL),
        );
        let session = &mut Session[session_addr];
        let s = session.state_code;
        if (s == STATE__SUCCESS || s == STATE__FAILED || s == STATE__CANCELLED) return;
        session.state_code = STATE__CANCELLED;
    }

    // ── Dealer: contribution ─────────────────────────────────────────────────

    /// `DealerContributionPq0`: per-recipient commitments, ciphertext digests and z_hash. Fixes
    /// the Π_LA challenge (from the commitments only) and opens the ACK window.
    entry fun on_dealer_commit(
        dealer: &signer,
        session_addr: address,
        commitments: vector<vector<u8>>,
        ct_digests: vector<vector<u8>>,
        z_hash: vector<u8>,
    ) acquires Session, DualSegments {
        let session = &mut Session[session_addr];
        assert!(address_of(dealer) == session.dealer, error::permission_denied(E_ONLY_DEALER_CAN_DO_THIS));
        assert!(session.state_code == STATE__DEALER_COMMIT, error::invalid_state(E_WRONG_STATE));
        let n = session.share_holders.length();
        assert!(commitments.length() == n && ct_digests.length() == n, error::invalid_argument(E_INVALID_CONTRIBUTION));
        assert!(commitments.all(|c| c.length() == DIGEST_BYTES), error::invalid_argument(E_INVALID_CONTRIBUTION));
        assert!(ct_digests.all(|c| c.length() == DIGEST_BYTES), error::invalid_argument(E_INVALID_CONTRIBUTION));
        assert!(z_hash.length() == DIGEST_BYTES, error::invalid_argument(E_INVALID_CONTRIBUTION));
        session.challenge_seed = if (exists<DualSegments>(session_addr)) {
            let dual = &DualSegments[session_addr];
            compute_dual_challenge_seed(session_addr, dual.old_size, n - dual.old_size, session.threshold, dual.new_threshold, &commitments)
        } else {
            compute_challenge_seed(session_addr, &commitments)
        };
        session.commitments = commitments;
        session.ct_digests = ct_digests;
        session.z_hash = z_hash;
        session.state_code = STATE__RECIPIENT_ACK;
        session.deal_time_micros = timestamp::now_microseconds();
    }

    // ── Recipient: ACK ───────────────────────────────────────────────────────

    /// ACK = "I fetched ct_k and z, the ct digest and z_hash matched, ct_k decrypted, the Π_LA
    /// check against c_k and z(beta_k) passed, and I durably stored the share". Must only be sent
    /// after persisting.
    /// Single sessions only (a dual-session address may hold two positions).
    public entry fun on_share_holder_ack(recipient: &signer, session_addr: address) acquires Session {
        assert!(!exists<DualSegments>(session_addr), error::invalid_argument(E_POSITION_REQUIRED));
        let session = &mut Session[session_addr];
        assert!(session.state_code == STATE__RECIPIENT_ACK, error::invalid_state(E_WRONG_STATE));
        let (found, idx) = session.share_holders.index_of(&address_of(recipient));
        assert!(found, error::permission_denied(E_RECIPIENT_NOT_FOUND));
        assert!(session.recipient_keys[idx].is_some(), error::invalid_state(E_NO_KEY_PINNED));
        assert!(!session.share_holder_acks[idx], error::invalid_state(E_ALREADY_ACKED));
        session.share_holder_acks[idx] = true;
        if (session.share_holder_acks.all(|ack| *ack)) {
            session.state_code = STATE__SUCCESS;
        };
    }

    /// ACK for position `position` (same meaning as `on_share_holder_ack`). Works in both modes;
    /// required in dual sessions, where old holder i is position i and new holder k is
    /// position n + k.
    public entry fun on_share_holder_ack_at(recipient: &signer, session_addr: address, position: u64) acquires Session {
        let session = &mut Session[session_addr];
        assert!(session.state_code == STATE__RECIPIENT_ACK, error::invalid_state(E_WRONG_STATE));
        assert!(
            position < session.share_holders.length() && session.share_holders[position] == address_of(recipient),
            error::permission_denied(E_RECIPIENT_NOT_FOUND),
        );
        assert!(session.recipient_keys[position].is_some(), error::invalid_state(E_NO_KEY_PINNED));
        assert!(!session.share_holder_acks[position], error::invalid_state(E_ALREADY_ACKED));
        session.share_holder_acks[position] = true;
        if (session.share_holder_acks.all(|ack| *ack)) {
            session.state_code = STATE__SUCCESS;
        };
    }

    // ── Dealer: public reveal on complaint ───────────────────────────────────

    /// Reveal path, step 1: upload z, elements [element_start, element_start + elements.length())
    /// in order (z_0 first), at most MAX_ELEMENTS_PER_TX per call, once per session.
    ///
    /// The first call closes the ACK window. It is allowed only after ACK_WINDOW_MICROS and only
    /// if at least n - f recipients ACKed, so at most f openings ever become public (more would
    /// hand an adversary t evaluations of the dealer's polynomial). In a dual session this holds
    /// per segment (n - f old and n' - f' new ACKs).
    ///
    /// When the last element arrives the chain checks the uploaded z against z_hash. A mismatch
    /// proves the dealer faulty (it committed to a z it cannot produce) and moves the session to
    /// FAILED. A dealer that never completes the upload never completes the session. There is no
    /// per-session deadline: `pq_dkg` / `pq_dkr` close their dealing phase at the latest
    /// `DEALING_PHASE_MICROS` after it started and cancel every session still open
    /// (`dealing_phase_result`), so a stuck session holds nothing up beyond that deadline.
    entry fun on_dealer_upload_z(
        dealer: &signer,
        session_addr: address,
        element_start: u64,
        elements: vector<vector<u64>>,
    ) acquires Session, PublicPolynomial, SignerStore, DualSegments {
        let z_len = z_length(session_addr);
        let session = &mut Session[session_addr];
        assert!(address_of(dealer) == session.dealer, error::permission_denied(E_ONLY_DEALER_CAN_DO_THIS));
        if (session.state_code == STATE__RECIPIENT_ACK) {
            open_reveal_phase(session, session_addr);
        };
        assert!(session.state_code == STATE__DEALER_REVEAL, error::invalid_state(E_WRONG_STATE));
        let z = &mut PublicPolynomial[session_addr].z;
        let num = elements.length();
        assert!(
            element_start == z.length() && num > 0 && num <= MAX_ELEMENTS_PER_TX && element_start + num <= z_len,
            error::invalid_argument(E_INVALID_Z_CHUNK),
        );
        elements.for_each(|e| {
            pq_rq::assert_canonical(&e);
            z.push_back(e);
        });
        if (z.length() == z_len && compute_z_hash(session_addr, z) != session.z_hash) {
            session.state_code = STATE__FAILED;
        };
    }

    /// Closes the ACK window (see `on_dealer_upload_z`) and creates the RevealStore.
    fun open_reveal_phase(session: &mut Session, session_addr: address) acquires SignerStore, DualSegments {
        let n = session.share_holders.length();
        assert!(
            timestamp::now_microseconds() - session.deal_time_micros > ACK_WINDOW_MICROS,
            error::invalid_state(E_TOO_EARLY_TO_REVEAL),
        );
        if (exists<DualSegments>(session_addr)) {
            let dual = &DualSegments[session_addr];
            let n_old = dual.old_size;
            let f_old = session.threshold - 1;
            let f_new = dual.new_threshold - 1;
            assert!(count_acks(session, 0, n_old) + f_old >= n_old, error::invalid_state(E_NOT_ENOUGH_ACKS));
            assert!(count_acks(session, n_old, n) + f_new >= n - n_old, error::invalid_state(E_NOT_ENOUGH_ACKS));
        } else {
            let num_acks = session.share_holder_acks.filter(|ack| *ack).length();
            let f = session.threshold - 1;
            assert!(num_acks + f >= n, error::invalid_state(E_NOT_ENOUGH_ACKS));
        };
        session.state_code = STATE__DEALER_REVEAL;
        let signer_store = &SignerStore[session_addr];
        let object_signer = signer_store.extend_ref.generate_signer_for_extending();
        move_to(&object_signer, RevealStore {
            progress: table::new(),
            elements: table::new(),
            salts: table::new(),
        });
    }

    /// Reveal path, step 2 (after all of z is uploaded and matched z_hash): reveal part of
    /// recipient `recipient_idx`'s opening: elements [element_start, element_start +
    /// elements.length()) of the 55, in order. `salt` (gamma_k) must be given with the first chunk
    /// and be empty afterwards. In a dual session `recipient_idx` is the global position and
    /// check 2 evaluates the segment's part of z (see module docs).
    ///
    /// When the last chunk of an opening arrives the chain checks
    ///   1. c_k == SHA3("ACE-PQVSS-v1/commit" || session || k || gamma_k || leaf_0..leaf_54), and
    ///   2. e_54 + sum_{m<54} d_m e_m == z(beta_k) in R_q.
    /// If either fails the dealer is provably faulty and the session moves to FAILED.
    /// When every non-ACKing recipient has a verified reveal, the session succeeds.
    entry fun on_dealer_reveal(
        dealer: &signer,
        session_addr: address,
        recipient_idx: u64,
        element_start: u64,
        salt: vector<u8>,
        elements: vector<vector<u64>>,
    ) acquires Session, PublicPolynomial, RevealStore, DualSegments {
        let is_dual = exists<DualSegments>(session_addr);
        let z_len = z_length(session_addr);
        let session = &mut Session[session_addr];
        assert!(address_of(dealer) == session.dealer, error::permission_denied(E_ONLY_DEALER_CAN_DO_THIS));
        let n = session.share_holders.length();
        assert!(session.state_code == STATE__DEALER_REVEAL, error::invalid_state(E_WRONG_STATE));
        assert!(PublicPolynomial[session_addr].z.length() == z_len, error::invalid_state(E_Z_NOT_UPLOADED));
        assert!(recipient_idx < n, error::invalid_argument(E_RECIPIENT_NOT_FOUND));
        assert!(
            !session.share_holder_acks[recipient_idx] && !session.reveal_verified[recipient_idx],
            error::invalid_argument(E_NOTHING_TO_REVEAL),
        );

        let store = &mut RevealStore[session_addr];
        if (element_start == 0) {
            assert!(!store.progress.contains(recipient_idx), error::invalid_argument(E_INVALID_REVEAL_CHUNK));
            assert!(salt.length() == SALT_BYTES, error::invalid_argument(E_INVALID_REVEAL_CHUNK));
            store.salts.add(recipient_idx, salt);
            store.progress.add(recipient_idx, RevealProgress {
                next_element: 0,
                salt,
                leaves: vector[],
                acc: pq_rq::zero(),
            });
        } else {
            assert!(salt.is_empty(), error::invalid_argument(E_INVALID_REVEAL_CHUNK));
        };
        assert!(store.progress.contains(recipient_idx), error::invalid_argument(E_INVALID_REVEAL_CHUNK));
        let num = elements.length();
        assert!(
            element_start == store.progress.borrow(recipient_idx).next_element && num > 0
                && num <= MAX_ELEMENTS_PER_TX && element_start + num <= OPENING_ELEMENTS,
            error::invalid_argument(E_INVALID_REVEAL_CHUNK),
        );

        let scalars = range(element_start, element_start + num).map(|m| challenge_scalar(&session.challenge_seed, m));
        let leaves = vector[];
        elements.for_each_ref(|e| {
            pq_rq::assert_canonical(e);
            leaves.append(sha3_256(bcs::to_bytes(e)));
        });
        let complete = {
            let progress = store.progress.borrow_mut(recipient_idx);
            progress.leaves.append(leaves);
            pq_rq::mul_acc_chunk(&mut progress.acc, &elements, &scalars);
            progress.next_element = element_start + num;
            progress.next_element == OPENING_ELEMENTS
        };
        let m = element_start;
        elements.for_each(|e| {
            store.elements.add(recipient_idx * OPENING_ELEMENTS + m, e);
            m += 1;
        });
        if (!complete) return;

        // Opening complete: verify it.
        let RevealProgress { next_element: _, salt, leaves, acc } = store.progress.remove(recipient_idx);
        let preimage = DOMAIN_COMMIT;
        preimage.append(bcs::to_bytes(&session_addr));
        preimage.append(bcs::to_bytes(&recipient_idx));
        preimage.append(salt);
        preimage.append(leaves);
        let commitment_ok = sha3_256(preimage) == session.commitments[recipient_idx];
        let relation_ok = commitment_ok && if (is_dual) {
            let dual = &DualSegments[session_addr];
            acc == eval_dual_z(&PublicPolynomial[session_addr].z, dual.old_size, session.threshold, dual.new_threshold, recipient_idx)
        } else {
            acc == pq_rq::eval_at_root(&PublicPolynomial[session_addr].z, recipient_idx)
        };
        if (!relation_ok) {
            session.state_code = STATE__FAILED;
            return;
        };
        session.reveal_verified[recipient_idx] = true;
        let all_covered = range(0, n).all(|k| session.share_holder_acks[*k] || session.reveal_verified[*k]);
        if (all_covered) {
            session.state_code = STATE__SUCCESS;
        };
    }

    fun count_acks(session: &Session, from: u64, to: u64): u64 {
        range(from, to).filter(|p| session.share_holder_acks[*p]).length()
    }

    /// Number of z elements: t, or t + t' - 1 in a dual session.
    fun z_length(session_addr: address): u64 acquires Session, DualSegments {
        let t = Session[session_addr].threshold;
        if (exists<DualSegments>(session_addr)) t + DualSegments[session_addr].new_threshold - 1 else t
    }

    /// Dual layout z = [z_0, za_1..za_{t-1}, zb_1..zb_{t'-1}]: position p < n evaluates
    /// (z_0, za_1..) at beta_p; position n + k evaluates (z_0, zb_1..) at beta_k.
    fun eval_dual_z(z: &vector<vector<u64>>, old_size: u64, t: u64, t_new: u64, position: u64): vector<u64> {
        if (position < old_size) {
            pq_rq::eval_at_root_split(z, 1, t, position)
        } else {
            pq_rq::eval_at_root_split(z, t, t_new, position - old_size)
        }
    }

    // ── Hashing helpers (wire format, see module docs) ───────────────────────

    fun compute_challenge_seed(session_addr: address, commitments: &vector<vector<u8>>): vector<u8> {
        let preimage = DOMAIN_CHALLENGE;
        preimage.append(bcs::to_bytes(&session_addr));
        commitments.for_each_ref(|c| preimage.append(*c));
        sha3_256(preimage)
    }

    fun compute_dual_challenge_seed(
        session_addr: address,
        old_size: u64,
        new_size: u64,
        t: u64,
        t_new: u64,
        commitments: &vector<vector<u8>>,
    ): vector<u8> {
        let preimage = DOMAIN_DUAL_CHALLENGE;
        preimage.append(bcs::to_bytes(&session_addr));
        preimage.append(bcs::to_bytes(&old_size));
        preimage.append(bcs::to_bytes(&new_size));
        preimage.append(bcs::to_bytes(&t));
        preimage.append(bcs::to_bytes(&t_new));
        commitments.for_each_ref(|c| preimage.append(*c));
        sha3_256(preimage)
    }

    fun compute_z_hash(session_addr: address, z: &vector<vector<u64>>): vector<u8> {
        let preimage = DOMAIN_Z_HASH;
        preimage.append(bcs::to_bytes(&session_addr));
        preimage.append(bcs::to_bytes(z));
        sha3_256(preimage)
    }

    /// d_m for element m; d_54 (the r term) is 1.
    fun challenge_scalar(challenge_seed: &vector<u8>, m: u64): u256 {
        if (m == MODULE_RANK) return 1;
        let preimage = *challenge_seed;
        preimage.append(bcs::to_bytes(&m));
        from_bcs::to_u256(sha3_256(preimage))
    }

    // ── Dealing phase of pq_dkg / pq_dkr ────────────────────────────────────

    #[view]
    /// `DEALING_PHASE_MICROS` (module docs).
    public fun dealing_phase_micros(): u64 { DEALING_PHASE_MICROS }

    /// The rule that closes the dealing phase of `pq_dkg` / `pq_dkr` (module docs, "Timing and
    /// the network model"). `sessions`: one session per dealer of a committee of
    /// n = sessions.length(); `start_micros`: when they all existed. Returns (done, failed):
    /// - done: at least n - f sessions succeeded, and no session is open or the deadline
    ///   `start_micros + DEALING_PHASE_MICROS` passed. The qualified set is every successful
    ///   session; the caller must cancel the ones still open.
    /// - failed: fewer than n - f sessions can still succeed (the others failed or were
    ///   cancelled), or the deadline passed with fewer than n - f successes.
    /// (false, false) while the phase is still running.
    public fun dealing_phase_result(sessions: &vector<address>, start_micros: u64): (bool, bool) acquires Session {
        let n = sessions.length();
        let quorum = n - derived_fault_bound(n);
        let num_success = 0;
        let num_dead = 0;
        sessions.for_each_ref(|v| {
            if (completed(*v)) num_success += 1
            else if (failed(*v) || cancelled(*v)) num_dead += 1;
        });
        let num_open = n - num_success - num_dead;
        let deadline_passed = timestamp::now_microseconds() >= start_micros + DEALING_PHASE_MICROS;
        if (n - num_dead < quorum || (deadline_passed && num_success < quorum)) return (false, true);
        (num_success >= quorum && (num_open == 0 || deadline_passed), false)
    }

    // ── Read API ─────────────────────────────────────────────────────────────

    public fun is_session(addr: address): bool {
        exists<Session>(addr)
    }

    public fun completed(session_addr: address): bool acquires Session {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state_code == STATE__SUCCESS
    }

    public fun failed(session_addr: address): bool acquires Session {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state_code == STATE__FAILED
    }

    public fun cancelled(session_addr: address): bool acquires Session {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state_code == STATE__CANCELLED
    }

    /// t (the old segment's threshold in a dual session).
    public fun threshold(session_addr: address): u64 acquires Session {
        Session[session_addr].threshold
    }

    #[view]
    public fun is_dual(session_addr: address): bool {
        exists<DualSegments>(session_addr)
    }

    #[view]
    /// (n, t, n', t') of a dual session.
    public fun dual_layout(session_addr: address): (u64, u64, u64, u64) acquires Session, DualSegments {
        let session = &Session[session_addr];
        let dual = &DualSegments[session_addr];
        (dual.old_size, session.threshold, session.share_holders.length() - dual.old_size, dual.new_threshold)
    }

    #[view]
    /// The key pinned per position: `some(epoch_change)` names `(share_holders[k], epoch_change)`;
    /// `none` where the holder had no key in the key set.
    public fun recipient_keys(session_addr: address): vector<Option<address>> acquires Session {
        Session[session_addr].recipient_keys
    }

    /// Per-position ACK flags of a completed session (1 = ACKed, 0 = revealed publicly).
    public fun ack_vec(session_addr: address): vector<u8> acquires Session {
        let session = &Session[session_addr];
        assert!(session.state_code == STATE__SUCCESS, error::invalid_state(E_NOT_COMPLETED));
        session.share_holder_acks.map_ref(|ack| if (*ack) 1 else 0)
    }

    #[view]
    public fun get_session_bcs(session_addr: address): vector<u8> acquires Session {
        bcs::to_bytes(&Session[session_addr])
    }

    #[view]
    /// Number of z elements uploaded on the reveal path so far (0 in the normal path).
    public fun num_z_uploaded(session_addr: address): u64 acquires PublicPolynomial {
        PublicPolynomial[session_addr].z.length()
    }

    #[view]
    /// z coefficient `l` (one R_q element) as uploaded by the dealer on the reveal path. Matches
    /// z_hash once all of z is uploaded and the session is not FAILED.
    public fun get_z_element(session_addr: address, l: u64): vector<u64> acquires PublicPolynomial {
        PublicPolynomial[session_addr].z[l]
    }

    #[view]
    /// The Π_LA challenge scalars d_0..d_54 (d_54 = 1). Aborts before the dealer commits.
    public fun challenge_scalars(session_addr: address): vector<u256> acquires Session {
        let seed = &Session[session_addr].challenge_seed;
        assert!(!seed.is_empty(), error::invalid_state(E_WRONG_STATE));
        range(0, OPENING_ELEMENTS).map(|m| challenge_scalar(seed, m))
    }

    #[view]
    /// Whether element `element_idx` of recipient `recipient_idx`'s opening was revealed.
    public fun has_revealed_element(session_addr: address, recipient_idx: u64, element_idx: u64): bool acquires RevealStore {
        exists<RevealStore>(session_addr)
            && RevealStore[session_addr].elements.contains(recipient_idx * OPENING_ELEMENTS + element_idx)
    }

    #[view]
    /// A publicly revealed opening element (only verified once `reveal_verified[recipient_idx]`).
    public fun get_revealed_element(session_addr: address, recipient_idx: u64, element_idx: u64): vector<u64> acquires RevealStore {
        *RevealStore[session_addr].elements.borrow(recipient_idx * OPENING_ELEMENTS + element_idx)
    }

    #[view]
    public fun get_revealed_salt(session_addr: address, recipient_idx: u64): vector<u8> acquires RevealStore {
        *RevealStore[session_addr].salts.borrow(recipient_idx)
    }

    // ── Test-only API ────────────────────────────────────────────────────────

    #[test_only]
    public fun commit_for_testing(
        dealer: &signer, session_addr: address, commitments: vector<vector<u8>>, ct_digests: vector<vector<u8>>, z_hash: vector<u8>,
    ) acquires Session, DualSegments {
        on_dealer_commit(dealer, session_addr, commitments, ct_digests, z_hash);
    }

    #[test_only]
    public fun upload_z_for_testing(
        dealer: &signer, session_addr: address, element_start: u64, elements: vector<vector<u64>>,
    ) acquires Session, PublicPolynomial, SignerStore, DualSegments {
        on_dealer_upload_z(dealer, session_addr, element_start, elements);
    }

    #[test_only]
    public fun ack_window_micros(): u64 { ACK_WINDOW_MICROS }

    #[test_only]
    /// Moves the chain clock just past the ACK window of a session committed now.
    public fun pass_ack_window_for_testing() {
        timestamp::fast_forward_seconds(ACK_WINDOW_MICROS / 1_000_000 + 1);
    }

    #[test_only]
    /// z_hash exactly as the chain computes it.
    public fun z_hash_for_testing(session_addr: address, z: &vector<vector<u64>>): vector<u8> {
        compute_z_hash(session_addr, z)
    }

    #[test_only]
    /// Number of z elements of the session: t, or t + t' - 1 in a dual session.
    public fun z_length_for_testing(session_addr: address): u64 acquires Session, DualSegments {
        z_length(session_addr)
    }

    #[test_only]
    public fun reveal_for_testing(
        dealer: &signer, session_addr: address, recipient_idx: u64, element_start: u64,
        salt: vector<u8>, elements: vector<vector<u64>>,
    ) acquires Session, PublicPolynomial, RevealStore, DualSegments {
        on_dealer_reveal(dealer, session_addr, recipient_idx, element_start, salt, elements);
    }

    #[test_only]
    /// Commit dummy digests and the hash of an all-zero z: enough for flows that never verify a
    /// reveal (`upload_dummy_z_for_testing` uploads the matching z).
    public fun deal_dummy_for_testing(dealer: &signer, session_addr: address) acquires Session, DualSegments {
        let n = Session[session_addr].share_holders.length();
        let z_len = z_length(session_addr);
        let digests = range(0, n).map(|k| sha3_256(bcs::to_bytes(&k)));
        let z_hash = compute_z_hash(session_addr, &range(0, z_len).map(|_| pq_rq::zero()));
        on_dealer_commit(dealer, session_addr, digests, digests, z_hash);
    }

    #[test_only]
    /// Upload the all-zero z committed by `deal_dummy_for_testing`, in chunks.
    public fun upload_dummy_z_for_testing(dealer: &signer, session_addr: address) acquires Session, PublicPolynomial, SignerStore, DualSegments {
        let z_len = z_length(session_addr);
        let posted = 0;
        while (posted < z_len) {
            let num = if (z_len - posted < MAX_ELEMENTS_PER_TX) z_len - posted else MAX_ELEMENTS_PER_TX;
            on_dealer_upload_z(dealer, session_addr, posted, range(0, num).map(|_| pq_rq::zero()));
            posted += num;
        };
    }

    #[test_only]
    /// Dummy deal, then ACKs from every signer in `ackers` that is a share holder (in a dual
    /// session: for every position it holds).
    public fun deal_and_ack_for_testing(dealer: &signer, session_addr: address, ackers: &vector<signer>) acquires Session, DualSegments {
        deal_dummy_for_testing(dealer, session_addr);
        ack_for_testing(session_addr, ackers);
    }

    #[test_only]
    /// ACKs from every signer in `ackers` for every position it holds (skipping positions with
    /// no pinned key, which cannot ACK).
    public fun ack_for_testing(session_addr: address, ackers: &vector<signer>) acquires Session {
        let dual = exists<DualSegments>(session_addr);
        ackers.for_each_ref(|a| {
            let holders = Session[session_addr].share_holders;
            let pins = Session[session_addr].recipient_keys;
            if (dual) {
                range(0, holders.length()).for_each(|p| {
                    if (holders[p] == address_of(a) && pins[p].is_some()) {
                        on_share_holder_ack_at(a, session_addr, p);
                    }
                });
            } else {
                let (found, p) = holders.index_of(&address_of(a));
                if (found && pins[p].is_some()) on_share_holder_ack(a, session_addr);
            }
        });
    }

    #[test_only]
    public fun dealer_of(session_addr: address): address acquires Session {
        Session[session_addr].dealer
    }

    #[test_only]
    public fun state_code(session_addr: address): u8 acquires Session {
        Session[session_addr].state_code
    }

    #[test_only]
    public fun opening_elements(): u64 { OPENING_ELEMENTS }

    #[test_only]
    public fun module_rank(): u64 { MODULE_RANK }

    #[test_only]
    public fun max_elements_per_tx(): u64 { MAX_ELEMENTS_PER_TX }

    #[test_only]
    /// c_k for a given opening, computed exactly as the chain does on reveal.
    public fun commitment_for_testing(session_addr: address, k: u64, salt: vector<u8>, opening: &vector<vector<u64>>): vector<u8> {
        let preimage = DOMAIN_COMMIT;
        preimage.append(bcs::to_bytes(&session_addr));
        preimage.append(bcs::to_bytes(&k));
        preimage.append(salt);
        opening.for_each_ref(|e| preimage.append(sha3_256(bcs::to_bytes(e))));
        sha3_256(preimage)
    }

    #[test_only]
    public fun state_success(): u8 { STATE__SUCCESS }

    #[test_only]
    public fun state_failed(): u8 { STATE__FAILED }

    #[test_only]
    public fun state_recipient_ack(): u8 { STATE__RECIPIENT_ACK }

    #[test_only]
    public fun state_dealer_reveal(): u8 { STATE__DEALER_REVEAL }

    #[test_only]
    public fun state_cancelled(): u8 { STATE__CANCELLED }
}
