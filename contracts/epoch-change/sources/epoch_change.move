/// An epoch change: reshares `secrets_to_reshare` and creates `new_secret_requests` for
/// `nxt_nodes`. See docs/auditor/protocols.md §6 and §9.5.
///
/// Each attempt is one session object; its address is the attempt's epoch-change id, which names
/// the attempt's keys, key set, shares and seeds. A retry after FAILED is a new session, so it
/// needs new keys. Both committees have 4 to 20 nodes (`pq_vss::committee_size_supported`).
///
/// State machine (`Session.state_code`):
/// - AWAIT_KEYS (4, only if a secret is involved): every node that must take part registers a
///   fresh X-Wing epoch key (`pq_share_key`) for this attempt's epoch-change id (the session
///   address): the new committee, plus the old committee if a secret is reshared (a DKG-only
///   transition needs no old-committee keys). AWAIT_KEYS ends as soon as every required node has
///   a key for exactly this epoch change, or at `KEY_WAIT_DEADLINE_MICROS` if at least n' - f' of
///   `nxt_nodes` (and, if a secret is reshared, n - f of `cur_nodes`) have one
///   (f = floor((n-1)/3), `pq_vss::derived_fault_bound`). Below that at the deadline: FAILED.
///   When it ends, the keys registered at that moment are recorded as the attempt's key set
///   (`key_set`). Every sub-session pins exactly those keys; later registrations are ignored. A
///   node without a key in the set is a no-key position in every sub-session: no ciphertext, its
///   share goes through the public reveal path and counts toward the reveal cap f. If the
///   attempt reaches DONE, the same key is the worker's request-envelope key for the new epoch
///   (`network` records the epoch change as current).
/// - START_DKRS (0) / START_DKGS (1): one sub-session per `touch`: a `pq_dkr` per secret to
///   reshare (from `cur_nodes`, which hold it under `old_epoch_change`), a `pq_dkg` per new
///   secret. Thresholds are derived from the committee sizes.
/// - AWAIT_SUBSESSION_COMPLETION (2): until every sub-session is DONE.
/// - DONE (3): `network` applies `results`.
/// - FAILED (5): entered if AWAIT_KEYS misses its threshold at its deadline, if any sub-session
///   failed, or if the attempt is not DONE within `TRANSITION_DEADLINE_MICROS` of its creation
///   (which also covers sub-sessions that stall without failing). Every unfinished sub-session
///   is cancelled. `results` aborts; `network` stays in the old epoch and may start a new
///   attempt (a new session).
module ace::epoch_change {
    use std::error;
    use std::signer::address_of;
    use aptos_framework::event;
    use aptos_framework::object::{Self, ExtendRef};
    use aptos_framework::timestamp;
    use ace::live;
    use ace::pq_dkg;
    use ace::pq_dkr;
    use ace::pq_vss::{Self, KeySet};
    use ace::secret_usage::{Self, Secret, SecretRequest};

    const E_SESSION_NOT_COMPLETED: u64 = 1;
    /// A committee is outside [4, 20].
    const E_COMMITTEE_SIZE_UNSUPPORTED: u64 = 4;

    const STATE__START_DKRS: u8 = 0;
    const STATE__START_DKGS: u8 = 1;
    const STATE__AWAIT_SUBSESSION_COMPLETION: u8 = 2;
    const STATE__DONE: u8 = 3;
    /// Waiting for fresh epoch keys (see module docs).
    const STATE__AWAIT_KEYS: u8 = 4;
    /// The attempt was abandoned (see module docs). Terminal.
    const STATE__FAILED: u8 = 5;

    /// `Session.failure` values.
    const FAILURE__NONE: u8 = 0;
    /// AWAIT_KEYS reached its deadline below n' - f' new (or n - f old) keys.
    const FAILURE__KEYS: u8 = 1;
    /// A sub-session failed.
    const FAILURE__SUBSESSION: u8 = 2;
    /// Not DONE within `TRANSITION_DEADLINE_MICROS`.
    const FAILURE__DEADLINE: u8 = 3;

    /// How long AWAIT_KEYS waits for every required key before it settles for n - f of each
    /// required committee (or fails). A node registers its key with one transaction as soon as
    /// it sees the transition; 10 minutes covers a node restart or an RPC outage with a wide
    /// margin, and the wait ends early once every key is present.
    const KEY_WAIT_DEADLINE_MICROS: u64 = 600_000_000;

    /// Overall deadline of an attempt, from its creation (AWAIT_KEYS included). The slowest
    /// expected transition (n = n' = 20, a few secrets: ~39 MB per old node per DKR, plus up to
    /// f public reveals of ~11 transactions each per dealing) takes about 35 minutes in the
    /// worst case: the 10-minute key wait, a dealing phase of at most
    /// `pq_vss::dealing_phase_micros()` (20 minutes), and a few minutes for masked openings and
    /// digests. One hour leaves a margin for restarts and RPC outages while bounding how long a
    /// stalled sub-session can hold the network in the old epoch before a retry.
    const TRANSITION_DEADLINE_MICROS: u64 = 3_600_000_000;

    struct Session has key {
        caller: address,
        cur_nodes: vector<address>,
        nxt_nodes: vector<address>,
        nxt_epoch_duration_micros: u64,
        /// The epoch change under which `cur_nodes` store their shares of `secrets_to_reshare`.
        old_epoch_change: address,
        secrets_to_reshare: vector<Secret>,
        new_secret_requests: vector<SecretRequest>,
        state_code: u8,
        dkgs: vector<address>,
        dkrs: vector<address>,
        /// Creation time: start of AWAIT_KEYS and of the overall deadline.
        start_micros: u64,
        /// The attempt's key set, recorded when AWAIT_KEYS ends (empty before, and for
        /// transitions without a secret).
        key_set: KeySet,
        /// `FAILURE__*`; `FAILURE__NONE` unless FAILED.
        failure: u8,
    }

    struct SignerStore has key {
        extend_ref: ExtendRef,
    }

    #[event]
    /// The attempt moved to FAILED (`reason`: 1 = keys, 2 = sub-session failed, 3 = deadline).
    struct EpochChangeFailed has drop, store {
        session_addr: address,
        reason: u8,
    }

    /// Create an epoch-change attempt from `cur_nodes` (holding `secrets_to_reshare` under
    /// `old_epoch_change`) to `nxt_nodes`; the returned session address is its epoch-change id.
    /// It starts in AWAIT_KEYS if a secret is involved, else in START_DKRS (see module docs).
    public fun new_attempt(
        caller: &signer,
        cur_nodes: vector<address>,
        nxt_nodes: vector<address>,
        nxt_epoch_duration_micros: u64,
        old_epoch_change: address,
        secrets_to_reshare: vector<Secret>,
        new_secret_requests: vector<SecretRequest>,
    ): address {
        assert_committee_size(cur_nodes.length());
        assert_committee_size(nxt_nodes.length());
        new_secret_requests.for_each_ref(|request| secret_usage::validate_request(request));
        let needs_keys = !secrets_to_reshare.is_empty() || !new_secret_requests.is_empty();
        let caller_addr = address_of(caller);
        let object_ref = object::create_sticky_object(caller_addr);
        let object_signer = object_ref.generate_signer();
        let session_addr = object_ref.address_from_constructor_ref();
        move_to(&object_signer, Session {
            caller: caller_addr,
            cur_nodes,
            nxt_nodes,
            nxt_epoch_duration_micros,
            old_epoch_change,
            secrets_to_reshare,
            new_secret_requests,
            state_code: if (needs_keys) STATE__AWAIT_KEYS else STATE__START_DKRS,
            dkgs: vector[],
            dkrs: vector[],
            start_micros: timestamp::now_microseconds(),
            key_set: pq_vss::empty_key_set(session_addr),
            failure: FAILURE__NONE,
        });
        move_to(&object_signer, SignerStore { extend_ref: object_ref.generate_extend_ref() });
        session_addr
    }

    fun assert_committee_size(n: u64) {
        assert!(pq_vss::committee_size_supported(n), error::invalid_argument(E_COMMITTEE_SIZE_UNSUPPORTED));
    }

    /// Nodes that must register a key in AWAIT_KEYS: `nxt_nodes`, plus `cur_nodes` (deduplicated)
    /// if a secret is reshared.
    fun key_holders(session: &Session): vector<address> {
        let nodes = session.nxt_nodes;
        if (!session.secrets_to_reshare.is_empty()) {
            session.cur_nodes.for_each_ref(|n| {
                if (!nodes.contains(n)) nodes.push_back(*n);
            });
        };
        nodes
    }

    /// AWAIT_KEYS: returns (proceed, fail). proceed: every required key is present, or the
    /// deadline passed with enough keys. fail: the deadline passed without enough. Counts keys
    /// registered for `session_addr` (the attempt's epoch-change id).
    fun keys_decision(session_addr: address, session: &Session, now: u64): (bool, bool) {
        let set = pq_vss::key_set_snapshot(session_addr, key_holders(session));
        let n_nxt = session.nxt_nodes.length();
        let nxt_fresh = pq_vss::key_set_count(&set, &session.nxt_nodes);
        let (cur_all, cur_enough) = if (!session.secrets_to_reshare.is_empty()) {
            let n = session.cur_nodes.length();
            let cur_fresh = pq_vss::key_set_count(&set, &session.cur_nodes);
            (cur_fresh == n, cur_fresh + pq_vss::derived_fault_bound(n) >= n)
        } else {
            (true, true)
        };
        if (nxt_fresh == n_nxt && cur_all) return (true, false);
        if (now < session.start_micros + KEY_WAIT_DEADLINE_MICROS) return (false, false);
        let enough = nxt_fresh + pq_vss::derived_fault_bound(n_nxt) >= n_nxt && cur_enough;
        (enough, !enough)
    }

    /// Advances the attempt by one step (module docs). `network::touch` calls it while the
    /// attempt runs; anyone may call it while this version is live.
    public fun touch(session_addr: address) {
        if (check_failed(session_addr)) return;
        let state_code = Session[session_addr].state_code;
        if (state_code == STATE__AWAIT_KEYS) {
            touch_await_keys(session_addr)
        } else if (state_code == STATE__START_DKRS) {
            start_next_dkr(session_addr)
        } else if (state_code == STATE__START_DKGS) {
            start_next_dkg(session_addr)
        } else if (state_code == STATE__AWAIT_SUBSESSION_COMPLETION) {
            check_subsessions(session_addr)
        }
    }

    fun touch_await_keys(session_addr: address) {
        let now = timestamp::now_microseconds();
        let (proceed, fail_now) = keys_decision(session_addr, &Session[session_addr], now);
        if (proceed) {
            let session = &mut Session[session_addr];
            session.key_set = pq_vss::key_set_snapshot(session_addr, key_holders(session));
            session.state_code = STATE__START_DKRS;
        } else if (fail_now) {
            fail(session_addr, FAILURE__KEYS);
        }
    }

    fun start_next_dkr(session_addr: address) {
        let session = &mut Session[session_addr];
        let idx = session.dkrs.length();
        if (idx >= session.secrets_to_reshare.length()) {
            session.state_code = STATE__START_DKGS;
            return
        };
        let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
        let dkr = pq_dkr::new_session(
            &caller, session.secrets_to_reshare[idx], session.old_epoch_change,
            session.cur_nodes, session.nxt_nodes, session.key_set,
        );
        session.dkrs.push_back(dkr);
    }

    fun start_next_dkg(session_addr: address) {
        let session = &mut Session[session_addr];
        let idx = session.dkgs.length();
        if (idx >= session.new_secret_requests.length()) {
            session.state_code = STATE__AWAIT_SUBSESSION_COMPLETION;
            return
        };
        let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
        let request = &session.new_secret_requests[idx];
        let dkg = pq_dkg::new_session(
            &caller, session.nxt_nodes, secret_usage::request_expected_usage(request),
            secret_usage::request_note(request), session.key_set,
        );
        session.dkgs.push_back(dkg);
    }

    fun check_subsessions(session_addr: address) {
        let session = &Session[session_addr];
        if (session.dkrs.any(|r| pq_dkr::failed(*r)) || session.dkgs.any(|g| pq_dkg::failed(*g))) {
            fail(session_addr, FAILURE__SUBSESSION);
        } else if (session.dkrs.all(|r| pq_dkr::completed(*r)) && session.dkgs.all(|g| pq_dkg::completed(*g))) {
            Session[session_addr].state_code = STATE__DONE;
        }
    }

    /// Move to FAILED and cancel every unfinished sub-session.
    fun fail(session_addr: address, reason: u8) {
        let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
        let session = &mut Session[session_addr];
        session.state_code = STATE__FAILED;
        session.failure = reason;
        session.dkgs.for_each_ref(|g| pq_dkg::cancel(&caller, *g));
        session.dkrs.for_each_ref(|r| pq_dkr::cancel(&caller, *r));
        event::emit(EpochChangeFailed { session_addr, reason });
    }

    /// Whether the attempt is FAILED. First applies the overall deadline: an attempt that is
    /// neither DONE nor FAILED `TRANSITION_DEADLINE_MICROS` after its creation moves to FAILED
    /// here (`network::touch` calls this, so the network rolls back even if the attempt makes no
    /// progress). Aborts unless this version is live.
    public fun check_failed(session_addr: address): bool {
        live::assert_live();
        let session = &Session[session_addr];
        if (session.state_code == STATE__FAILED) return true;
        if (session.state_code == STATE__DONE) return false;
        if (timestamp::now_microseconds() < session.start_micros + TRANSITION_DEADLINE_MICROS) return false;
        fail(session_addr, FAILURE__DEADLINE);
        true
    }

    #[view]
    /// True iff `addr` is an epoch-change session.
    public fun is_session(addr: address): bool {
        exists<Session>(addr)
    }

    public fun completed(session_addr: address): bool {
        Session[session_addr].state_code == STATE__DONE
    }

    #[view]
    /// True iff the attempt is FAILED (as recorded; see `check_failed` for the deadline).
    public fun failed(session_addr: address): bool {
        Session[session_addr].state_code == STATE__FAILED
    }

    #[view]
    /// Why the attempt FAILED: 0 = not failed, 1 = AWAIT_KEYS below threshold at its deadline,
    /// 2 = a sub-session failed, 3 = overall deadline.
    public fun failure_reason(session_addr: address): u8 {
        Session[session_addr].failure
    }

    #[view]
    /// (AWAIT_KEYS deadline, overall deadline) as absolute ledger times in µs.
    public fun deadlines_micros(session_addr: address): (u64, u64) {
        let start = Session[session_addr].start_micros;
        (start + KEY_WAIT_DEADLINE_MICROS, start + TRANSITION_DEADLINE_MICROS)
    }

    #[view]
    /// Whether this attempt needs epoch keys, registered in `pq_share_key` for `session_addr`
    /// (its epoch-change id): true iff a secret is reshared or created.
    public fun requires_pq_keys(session_addr: address): bool {
        let session = &Session[session_addr];
        !session.secrets_to_reshare.is_empty() || !session.new_secret_requests.is_empty()
    }

    #[view]
    /// Whether `node` must register an epoch key for `session_addr`: the attempt needs keys and
    /// `node` is in `nxt_nodes`, or in `cur_nodes` and a secret is reshared.
    public fun pq_needs_key(session_addr: address, node: address): bool {
        if (!requires_pq_keys(session_addr)) return false;
        key_holders(&Session[session_addr]).contains(&node)
    }

    #[view]
    /// The attempt's key set: (nodes, has_key); has_key[i] is true iff nodes[i] had a key
    /// registered for `session_addr` when AWAIT_KEYS ended. Empty until then.
    public fun key_set_of(session_addr: address): (vector<address>, vector<bool>) {
        let (_, nodes, has_key) = pq_vss::key_set_fields(&Session[session_addr].key_set);
        (nodes, has_key)
    }

    #[view]
    /// True while the session waits for fresh epoch keys (AWAIT_KEYS).
    public fun awaiting_keys(session_addr: address): bool {
        Session[session_addr].state_code == STATE__AWAIT_KEYS
    }

    /// The attempt's new committee.
    public fun nxt_nodes(session_addr: address): vector<address> {
        Session[session_addr].nxt_nodes
    }

    /// (nxt_nodes, secrets, nxt_epoch_duration_micros) of a DONE attempt. `secrets`: the
    /// reshared ones in `secrets_to_reshare` order, then the new ones in request order. Aborts
    /// unless DONE (in particular on FAILED).
    public fun results(session_addr: address): (vector<address>, vector<Secret>, u64) {
        let session = &Session[session_addr];
        assert!(session.state_code == STATE__DONE, error::invalid_argument(E_SESSION_NOT_COMPLETED));
        let secrets = session.dkrs.map_ref(|r| pq_dkr::secret_of(*r));
        secrets.append(session.dkgs.map_ref(|g| pq_dkg::secret_of(*g)));
        (session.nxt_nodes, secrets, session.nxt_epoch_duration_micros)
    }

    #[test_only]
    /// (dkrs, dkgs) created so far.
    public fun subsessions_for_testing(session_addr: address): (vector<address>, vector<address>) {
        (Session[session_addr].dkrs, Session[session_addr].dkgs)
    }

    #[test_only]
    /// True once every sub-session exists (AWAIT_SUBSESSION_COMPLETION or later).
    public fun subsessions_created_for_testing(session_addr: address): bool {
        let state_code = Session[session_addr].state_code;
        state_code == STATE__AWAIT_SUBSESSION_COMPLETION || state_code == STATE__DONE
    }
}
