/// An epoch change: reshares `secrets_to_reshare` and creates `new_secret_requests` for
/// `nxt_nodes`. See docs/auditor/protocols.md §6 and §9.5.
///
/// State machine (`Session.state_code`; codes 0-3 are v5's, 4 and 5 are new):
///
/// - AWAIT_KEYS (4, only if a post-quantum secret is involved): every node that must take part
///   registers a fresh X-Wing epoch key (`pq_share_key`) under this attempt's label `key_epoch`:
///   the new committee, plus the old committee if a PQ secret is reshared (a DKG-only transition
///   needs no old-committee keys). The label is assigned by `ace::network` from a monotonic
///   transition counter (unique per attempt, so a retry after FAILED needs new keys; it is not
///   the epoch number). AWAIT_KEYS ends as soon as every required node has a key under exactly
///   that label, or at `KEY_WAIT_DEADLINE_MICROS` if at least n' - f' of `nxt_nodes` (and, if a PQ
///   secret is reshared, n - f of `cur_nodes`) have one (f = floor((n-1)/3), the PQ fault bound,
///   `pq_vss::derived_fault_bound`). Below that at the deadline: FAILED.
///   When it ends, the keys registered at that moment are recorded as the attempt's key set
///   (`pq_vss::KeySet` in `Attempt`). Every PQ sub-session pins exactly those keys; later
///   registrations are ignored. A node without a key in the set is a NO_KEY position in every
///   sub-session: no ciphertext, its share goes through the public reveal path and counts
///   toward the reveal cap f. If the attempt reaches DONE, the same key is the worker's
///   request-envelope key for the new epoch (`network` records the label).
/// - START_DKRS (0) / START_DKGS (1): one sub-session per `touch`: `pq_dkr` / `dkr` per secret to
///   reshare, `pq_dkg` / `dkg` per new secret. PQ sub-sessions derive t from the node count and
///   ignore `nxt_threshold` (the BLS threshold).
/// - AWAIT_SUBSESSION_COMPLETION (2): until every sub-session is DONE.
/// - DONE (3): `network` applies `results`.
/// - FAILED (5): entered if AWAIT_KEYS misses its threshold at its deadline, if any sub-session
///   failed, or if the attempt is not DONE within `TRANSITION_DEADLINE_MICROS` of its creation
///   (which also covers sub-sessions that stall without failing). Every unfinished PQ
///   sub-session (and v5 `dkg`) is cancelled. `results` aborts; `network` stays in the old epoch
///   and may start a new attempt with a new label.
///
/// Sessions created by the legacy `new_session` (no `Attempt` resource; BLS-only) have no
/// deadline; they still go to FAILED if a sub-session fails.
module ace::epoch_change {
    use ace::dkr;
    use aptos_framework::event;
    use aptos_framework::object::{Self, ExtendRef};
    use ace::dkg;
    use ace::group;
    use ace::pq_dkg;
    use ace::pq_dkr;
    use ace::pq_vss;
    use ace::secret_usage;
    use aptos_framework::timestamp;
    use std::error;

    const E_SESSION_NOT_COMPLETED: u64 = 1;
    /// The transition involves a PQ secret, which needs a key label: use
    /// `new_session_with_key_epoch`.
    const E_PQ_REQUIRES_KEY_EPOCH: u64 = 2;
    /// `key_epoch` must be in [1, u64::MAX - 1] (0 is the bootstrap label, u64::MAX is reserved).
    const E_INVALID_KEY_EPOCH: u64 = 3;
    /// A committee that must hold a PQ secret is outside [4, 20].
    const E_PQ_COMMITTEE_SIZE_UNSUPPORTED: u64 = 4;

    const STATE__START_DKRS: u8 = 0;
    const STATE__START_DKGS: u8 = 1;
    const STATE__AWAIT_SUBSESSION_COMPLETION: u8 = 2;
    const STATE__DONE: u8 = 3;
    /// Waiting for fresh PQ epoch keys (see module docs). Numbered after DONE so the existing
    /// codes are unchanged.
    const STATE__AWAIT_KEYS: u8 = 4;
    /// The attempt was abandoned (see module docs). Terminal.
    const STATE__FAILED: u8 = 5;

    /// `Attempt.failure` values.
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
    /// expected transition (n = n' = 20, a few PQ secrets: ~39 MB per old node per DKR, plus up
    /// to f public reveals of ~11 transactions each per dealing) takes about 35 minutes in the
    /// worst case: the 10-minute key wait, a PQ dealing phase of at most
    /// `pq_vss::dealing_phase_micros()` (20 minutes), and a few minutes for masked openings and
    /// digests. One hour leaves a margin for restarts and RPC outages while bounding how long a
    /// stalled sub-session can hold the network in the old epoch before a retry.
    const TRANSITION_DEADLINE_MICROS: u64 = 3_600_000_000;

    struct Session has key {
        caller: address,
        cur_nodes: vector<address>,
        cur_threshold: u64,
        nxt_nodes: vector<address>,
        nxt_threshold: u64,
        nxt_epoch_duration_micros: u64,
        secrets_to_reshare: vector<address>,
        new_secret_requests: vector<secret_usage::SecretRequest>,
        state_code: u8,
        dkgs: vector<address>,
        dkrs: vector<address>,
    }

    struct SignerStore has key {
        extend_ref: ExtendRef,
    }

    /// Present on every session created by `new_session_with_key_epoch` (a separate resource so
    /// the `Session` layout stays upgrade-compatible): the attempt's label, deadlines, key set
    /// and failure reason.
    struct Attempt has key {
        /// This attempt's PQ key label; 0 if the transition involves no PQ secret.
        key_epoch: u64,
        /// Creation time: start of AWAIT_KEYS and of the overall deadline.
        start_micros: u64,
        /// Whether a PQ secret is reshared (then old-committee keys are required too).
        reshares_pq: bool,
        /// The attempt's key set, recorded when AWAIT_KEYS ends (empty before, and for
        /// transitions without a PQ secret).
        key_set: pq_vss::KeySet,
        /// `FAILURE__*`; `FAILURE__NONE` unless FAILED.
        failure: u8,
    }

    #[event]
    /// The attempt moved to FAILED (`reason`: 1 = keys, 2 = sub-session failed, 3 = deadline).
    struct EpochChangeFailed has drop, store {
        session_addr: address,
        reason: u8,
    }

    #[lint::allow_unsafe_randomness]
    /// Legacy constructor without a key label. Aborts if the transition involves a PQ secret
    /// (PQ subsessions need the attempt's key label to pin fresh share keys); use
    /// `new_session_with_key_epoch` instead.
    public fun new_session(
        caller: &signer,
        cur_nodes: vector<address>,
        cur_threshold: u64,
        nxt_nodes: vector<address>,
        nxt_threshold: u64,
        nxt_epoch_duration_micros: u64,
        secrets_to_reshare: vector<address>,
        new_secret_requests: vector<secret_usage::SecretRequest>,
    ): address {
        assert!(
            !involves_pq(&secrets_to_reshare, &new_secret_requests),
            error::invalid_argument(E_PQ_REQUIRES_KEY_EPOCH),
        );
        let (session_addr, _) = create(
            caller, cur_nodes, cur_threshold, nxt_nodes, nxt_threshold, nxt_epoch_duration_micros,
            secrets_to_reshare, new_secret_requests, STATE__START_DKRS,
        );
        session_addr
    }

    #[lint::allow_unsafe_randomness]
    /// Create an epoch-change attempt with key label `key_epoch` (unique per attempt, from the
    /// caller's monotonic transition counter). If it involves a PQ secret (one to reshare or one
    /// requested), it starts in AWAIT_KEYS (see module docs); otherwise directly in START_DKRS,
    /// as with `new_session`, and records no label. Either way the attempt has the overall
    /// deadline and can go to FAILED.
    public fun new_session_with_key_epoch(
        caller: &signer,
        key_epoch: u64,
        cur_nodes: vector<address>,
        cur_threshold: u64,
        nxt_nodes: vector<address>,
        nxt_threshold: u64,
        nxt_epoch_duration_micros: u64,
        secrets_to_reshare: vector<address>,
        new_secret_requests: vector<secret_usage::SecretRequest>,
    ): address {
        assert!(key_epoch != 0 && key_epoch != 0xffffffffffffffff, error::invalid_argument(E_INVALID_KEY_EPOCH));
        let pq = involves_pq(&secrets_to_reshare, &new_secret_requests);
        let reshares_pq = secrets_to_reshare.any(|secret| is_pq_secret(*secret));
        if (pq) {
            assert!(pq_vss::committee_size_supported(nxt_nodes.length()), error::invalid_argument(E_PQ_COMMITTEE_SIZE_UNSUPPORTED));
        };
        if (reshares_pq) {
            assert!(pq_vss::committee_size_supported(cur_nodes.length()), error::invalid_argument(E_PQ_COMMITTEE_SIZE_UNSUPPORTED));
        };
        let state_code = if (pq) STATE__AWAIT_KEYS else STATE__START_DKRS;
        let (session_addr, object_signer) = create(
            caller, cur_nodes, cur_threshold, nxt_nodes, nxt_threshold, nxt_epoch_duration_micros,
            secrets_to_reshare, new_secret_requests, state_code,
        );
        let label = if (pq) key_epoch else 0;
        move_to(&object_signer, Attempt {
            key_epoch: label,
            start_micros: timestamp::now_microseconds(),
            reshares_pq,
            key_set: pq_vss::empty_key_set(key_epoch),
            failure: FAILURE__NONE,
        });
        session_addr
    }

    fun create(
        caller: &signer,
        cur_nodes: vector<address>,
        cur_threshold: u64,
        nxt_nodes: vector<address>,
        nxt_threshold: u64,
        nxt_epoch_duration_micros: u64,
        secrets_to_reshare: vector<address>,
        new_secret_requests: vector<secret_usage::SecretRequest>,
        state_code: u8,
    ): (address, signer) {
        new_secret_requests.for_each_ref(|request| {
            secret_usage::validate_request(request);
        });

        let caller_addr = caller.address_of();
        let object_ref = object::create_sticky_object(caller_addr);
        let object_signer = object_ref.generate_signer();
        let extend_ref = object_ref.generate_extend_ref();
        let session_addr = object_ref.address_from_constructor_ref();

        let session = Session {
            caller: caller_addr,
            cur_nodes,
            cur_threshold,
            nxt_nodes,
            nxt_threshold,
            nxt_epoch_duration_micros,
            secrets_to_reshare,
            new_secret_requests,
            state_code,
            dkgs: vector[],
            dkrs: vector[],
        };

        move_to(&object_signer, session);
        move_to(&object_signer, SignerStore {
            extend_ref,
        });

        (session_addr, object_signer)
    }

    fun involves_pq(secrets_to_reshare: &vector<address>, new_secret_requests: &vector<secret_usage::SecretRequest>): bool {
        secrets_to_reshare.any(|secret| is_pq_secret(*secret))
            || new_secret_requests.any(|request| secret_usage::request_is_pq(request))
    }

    /// Nodes that must register a key in AWAIT_KEYS: `nxt_nodes`, plus `cur_nodes` (deduplicated)
    /// if a PQ secret is reshared.
    fun key_holders(session: &Session, reshares_pq: bool): vector<address> {
        let nodes = session.nxt_nodes;
        if (reshares_pq) {
            session.cur_nodes.for_each_ref(|n| {
                if (!nodes.contains(n)) nodes.push_back(*n);
            });
        };
        nodes
    }

    /// AWAIT_KEYS: `true` = proceed (every required key present, or the deadline passed with
    /// enough keys); `false` = keep waiting, or FAILED if the deadline passed without enough.
    /// Returns (proceed, fail).
    fun keys_decision(session: &Session, attempt: &Attempt, now: u64): (bool, bool) {
        let set = pq_vss::key_set_snapshot(attempt.key_epoch, key_holders(session, attempt.reshares_pq));
        let n_nxt = session.nxt_nodes.length();
        let nxt_fresh = pq_vss::key_set_count(&set, &session.nxt_nodes);
        let (cur_all, cur_enough) = if (attempt.reshares_pq) {
            let n = session.cur_nodes.length();
            let cur_fresh = pq_vss::key_set_count(&set, &session.cur_nodes);
            (cur_fresh == n, cur_fresh + pq_vss::derived_fault_bound(n) >= n)
        } else {
            (true, true)
        };
        if (nxt_fresh == n_nxt && cur_all) return (true, false);
        let deadline_passed = now >= attempt.start_micros + KEY_WAIT_DEADLINE_MICROS;
        if (!deadline_passed) return (false, false);
        let enough = nxt_fresh + pq_vss::derived_fault_bound(n_nxt) >= n_nxt && cur_enough;
        (enough, !enough)
    }

    #[randomness]
    entry fun touch(session_addr: address) {
        if (check_failed(session_addr)) return;
        let state_code = Session[session_addr].state_code;
        if (state_code == STATE__DONE) return;
        if (state_code == STATE__AWAIT_KEYS) {
            let (proceed, fail_now) = keys_decision(&Session[session_addr], &Attempt[session_addr], timestamp::now_microseconds());
            if (proceed) {
                let holders = key_holders(&Session[session_addr], Attempt[session_addr].reshares_pq);
                let attempt = &mut Attempt[session_addr];
                attempt.key_set = pq_vss::key_set_snapshot(attempt.key_epoch, holders);
                Session[session_addr].state_code = STATE__START_DKRS;
            } else if (fail_now) {
                fail(session_addr, FAILURE__KEYS);
            };
            return
        };
        let session = &mut Session[session_addr];
        if (state_code == STATE__START_DKRS) {
            let idx = session.dkrs.length();
            if (idx >= session.secrets_to_reshare.length()) {
                session.state_code = STATE__START_DKGS;
                return;
            };
            let signer_store = &SignerStore[session_addr];
            let caller = signer_store.extend_ref.generate_signer_for_extending();
            let secret = session.secrets_to_reshare[idx];
            let dkr = if (is_pq_secret(secret)) {
                // PQ secrets derive their threshold from nxt_nodes and ignore nxt_threshold.
                pq_dkr::new_session(&caller, secret, session.nxt_nodes, key_set(session_addr))
            } else {
                dkr::new_session(&caller, secret, session.nxt_nodes, session.nxt_threshold)
            };
            session.dkrs.push_back(dkr);
        } else if (state_code == STATE__START_DKGS) {
            let idx = session.dkgs.length();
            if (idx >= session.new_secret_requests.length()) {
                session.state_code = STATE__AWAIT_SUBSESSION_COMPLETION;
                return;
            };
            let signer_store = &SignerStore[session_addr];
            let caller = signer_store.extend_ref.generate_signer_for_extending();
            let request = &session.new_secret_requests[idx];
            let dkg = if (secret_usage::request_is_pq(request)) {
                // PQ secrets derive their threshold from nxt_nodes and ignore nxt_threshold.
                pq_dkg::new_session(
                    &caller,
                    session.nxt_nodes,
                    secret_usage::request_expected_usage(request),
                    secret_usage::request_note(request),
                    key_set(session_addr),
                )
            } else {
                let group_scheme = secret_usage::request_group_scheme(request);
                dkg::new_session(
                    &caller,
                    session.nxt_nodes,
                    session.nxt_threshold,
                    group::rand_element(group_scheme),
                    secret_usage::request_expected_usage(request),
                    secret_usage::request_note(request),
                )
            };
            session.dkgs.push_back(dkg);
        } else if (state_code == STATE__AWAIT_SUBSESSION_COMPLETION) {
            let any_failed = session.dkrs.any(|r| dkr::failed(*r) || pq_dkr::failed(*r))
                || session.dkgs.any(|g| dkg::failed(*g) || pq_dkg::failed(*g));
            if (any_failed) {
                fail(session_addr, FAILURE__SUBSESSION);
                return
            };
            let all_dkr_completed = session.dkrs.all(|dkr| dkr::completed(*dkr) || pq_dkr::completed(*dkr));
            let all_dkg_completed = session.dkgs.all(|dkg| dkg::completed(*dkg) || pq_dkg::completed(*dkg));
            if (all_dkr_completed && all_dkg_completed) {
                session.state_code = STATE__DONE;
            }
        }
    }

    /// The attempt's recorded key set (an empty one for sessions without `Attempt`).
    fun key_set(session_addr: address): pq_vss::KeySet {
        assert!(exists<Attempt>(session_addr), error::invalid_state(E_PQ_REQUIRES_KEY_EPOCH));
        Attempt[session_addr].key_set
    }

    /// Move to FAILED: cancel every unfinished PQ sub-session and v5 `dkg` (v5 `dkr` has no
    /// cancel; nothing references it once the attempt is abandoned).
    fun fail(session_addr: address, reason: u8) {
        let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
        let session = &mut Session[session_addr];
        session.state_code = STATE__FAILED;
        session.dkgs.for_each_ref(|g| {
            if (pq_dkg::is_session(*g)) {
                pq_dkg::cancel(&caller, *g);
            } else if (dkg::is_session(*g) && !dkg::completed(*g)) {
                dkg::cancel(&caller, *g);
            }
        });
        session.dkrs.for_each_ref(|r| {
            if (pq_dkr::is_session(*r)) pq_dkr::cancel(&caller, *r);
        });
        if (exists<Attempt>(session_addr)) {
            Attempt[session_addr].failure = reason;
        };
        event::emit(EpochChangeFailed { session_addr, reason });
    }

    /// Whether the attempt is FAILED. First applies the overall deadline: an attempt with an
    /// `Attempt` resource that is neither DONE nor FAILED `TRANSITION_DEADLINE_MICROS` after its
    /// creation moves to FAILED here (anyone may trigger it; `network::touch` does, so the
    /// network rolls back even if nobody touches the epoch change itself).
    public fun check_failed(session_addr: address): bool {
        let state_code = Session[session_addr].state_code;
        if (state_code == STATE__FAILED) return true;
        if (state_code == STATE__DONE || !exists<Attempt>(session_addr)) return false;
        if (timestamp::now_microseconds() < Attempt[session_addr].start_micros + TRANSITION_DEADLINE_MICROS) return false;
        fail(session_addr, FAILURE__DEADLINE);
        true
    }

    /// True iff `secret` (a current secret session address) is a post-quantum secret, i.e. its
    /// lineage is reshared by `pq_dkr` rather than `dkr`.
    public fun is_pq_secret(secret: address): bool {
        pq_dkg::is_session(secret) || pq_dkr::is_session(secret)
    }

    public fun completed(session_addr: address): bool {
        let session = &Session[session_addr];
        session.state_code == STATE__DONE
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
        if (exists<Attempt>(session_addr)) Attempt[session_addr].failure else 0
    }

    #[view]
    /// (AWAIT_KEYS deadline, overall deadline) as absolute ledger times in µs; (0, 0) for
    /// sessions without deadlines (legacy constructor).
    public fun deadlines_micros(session_addr: address): (u64, u64) {
        if (!exists<Attempt>(session_addr)) return (0, 0);
        let start = Attempt[session_addr].start_micros;
        (start + KEY_WAIT_DEADLINE_MICROS, start + TRANSITION_DEADLINE_MICROS)
    }

    #[view]
    /// This attempt's PQ key label (`pq_share_key` key_epoch), or 0 if the session has none
    /// (BLS-only, or created by the legacy `new_session`).
    public fun pq_key_epoch_of(session_addr: address): u64 {
        if (exists<Attempt>(session_addr)) Attempt[session_addr].key_epoch else 0
    }

    #[view]
    /// Whether `node` must register an epoch key under `pq_key_epoch_of(session_addr)`: it is in
    /// `nxt_nodes`, or in `cur_nodes` and a PQ secret is reshared. Always false for transitions
    /// without a PQ secret.
    public fun pq_needs_key(session_addr: address, node: address): bool {
        if (pq_key_epoch_of(session_addr) == 0) return false;
        let session = &Session[session_addr];
        session.nxt_nodes.contains(&node) || (Attempt[session_addr].reshares_pq && session.cur_nodes.contains(&node))
    }

    #[view]
    /// The attempt's key set: (label, nodes, key_epochs); key_epochs[i] is the label or
    /// `pq_vss::no_key_epoch()`. Empty until AWAIT_KEYS ends.
    public fun key_set_of(session_addr: address): (u64, vector<address>, vector<u64>) {
        if (!exists<Attempt>(session_addr)) return (0, vector[], vector[]);
        pq_vss::key_set_fields(&Attempt[session_addr].key_set)
    }

    #[view]
    /// True while the session waits for fresh PQ epoch keys (AWAIT_KEYS).
    public fun awaiting_keys(session_addr: address): bool {
        Session[session_addr].state_code == STATE__AWAIT_KEYS
    }

    /// Returns (nxt_nodes, nxt_threshold) for external view composition (e.g. network::state_view_v0_bcs).
    public fun nxt_nodes_and_threshold(session_addr: address): (vector<address>, u64) {
        let session = &Session[session_addr];
        (session.nxt_nodes, session.nxt_threshold)
    }

    /// Assuming session is completed, returns:
    /// - new epoch nodes
    /// - new epoch threshold
    /// - new secrets
    /// - new epoch duration
    /// Aborts unless DONE (in particular on FAILED).
    public fun results(session_addr: address): (vector<address>, u64, vector<address>, u64) {
        let session = &Session[session_addr];
        assert!(session.state_code == STATE__DONE, error::invalid_argument(E_SESSION_NOT_COMPLETED));
        let secrets = session.dkrs;
        secrets.append(session.dkgs);
        (session.nxt_nodes, session.nxt_threshold, secrets, session.nxt_epoch_duration_micros)
    }

    // ── Tests ────────────────────────────────────────────────────────────────

    #[test_only]
    use std::signer::address_of;
    #[test_only]
    use std::string::utf8;
    #[test_only]
    use std::vector::range;
    #[test_only]
    use ace::pq_share_key;

    #[test_only]
    #[lint::allow_unsafe_randomness]
    /// `touch` for other packages' tests (it is a private entry function).
    public fun touch_for_testing(session_addr: address) {
        touch(session_addr);
    }

    #[test_only]
    /// (dkrs, dkgs) created so far.
    public fun subsessions_for_testing(session_addr: address): (vector<address>, vector<address>) {
        (Session[session_addr].dkrs, Session[session_addr].dkgs)
    }

    #[test_only]
    fun setup_time(framework: &signer) {
        timestamp::set_time_has_started_for_testing(framework);
        aptos_framework::randomness::initialize_for_testing(framework);
    }

    #[test_only]
    fun register(ws: &vector<signer>, idx: vector<u64>, label: u64) {
        idx.for_each(|i| pq_share_key::register(&ws[i], label, pq_share_key::test_xwing_ek_bytes((label as u8))));
    }

    #[test_only]
    fun addrs(ws: &vector<signer>, from: u64, to: u64): vector<address> {
        range(from, to).map(|i| address_of(&ws[i]))
    }

    #[test_only]
    fun pq_request(): secret_usage::SecretRequest {
        secret_usage::new_request(secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"))
    }

    #[test_only]
    /// A completed pq_dkg among `nodes` (= ws[0..n)) pinning their keys under `label`: every
    /// dealer completes and every holder ACKs, so it finishes at once.
    fun completed_pq_secret(framework: &signer, ws: &vector<signer>, nodes: vector<address>, label: u64): address {
        let n = nodes.length();
        let pq = pq_dkg::new_session(
            framework, nodes, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"),
            pq_vss::key_set_snapshot(label, nodes),
        );
        range(0, n + 1).for_each(|_| pq_dkg::touch(pq));
        let vss = pq_dkg::vss_sessions_for_testing(pq);
        range(0, n).for_each(|i| pq_vss::deal_and_ack_for_testing(&ws[i], vss[i], ws));
        pq_dkg::touch(pq);
        assert!(pq_dkg::completed(pq), 900);
        pq
    }

    #[test_only]
    /// Touch until the session has left AWAIT_KEYS and created every subsession.
    fun create_subsessions(ec: address) {
        let i = 0;
        while (Session[ec].state_code != STATE__AWAIT_SUBSESSION_COMPLETION && i < 50) {
            touch(ec);
            i += 1;
        };
        assert!(Session[ec].state_code == STATE__AWAIT_SUBSESSION_COMPLETION, 901);
    }

    #[test_only]
    /// Dummy dealing; holders 0..2 ACK (3 of 4, within f = 1); after the ACK window the dealer
    /// uploads a z that does not match z_hash, which moves the VSS session to FAILED.
    fun fail_dealer(dealer: &signer, vss: address, ws: &vector<signer>) {
        pq_vss::deal_dummy_for_testing(dealer, vss);
        range(0, 3).for_each(|i| pq_vss::on_share_holder_ack(&ws[i], vss));
        pq_vss::pass_ack_window_for_testing();
        let bad = range(0, 2).map(|_| ace::pq_rq::test_element(7));
        pq_vss::upload_z_for_testing(dealer, vss, 0, bad);
        assert!(pq_vss::failed(vss), 902);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// A PQ secret request goes to pq_dkg (threshold derived, nxt_threshold ignored); resharing
    /// it goes to pq_dkr; the epoch change waits for both. Every attempt has its own key label
    /// and every sub-session pins the attempt's key set.
    fun test_epoch_change_dispatches_pq_secrets(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup_time(&framework);
        let ws = vector[a, b, c, d, e];
        register(&ws, vector[0, 1, 2, 3, 4], 1);
        let all = addrs(&ws, 0, 5);
        let four = addrs(&ws, 0, 4);

        // Epoch change 1 (label 1): create a PQ secret on 4 nodes. nxt_threshold = 3 is the BLS
        // value. Every key is already registered, so AWAIT_KEYS ends on the first touch.
        let ec1 = new_session_with_key_epoch(&ace, 1, four, 3, four, 3, 60_000_000, vector[], vector[pq_request()]);
        assert!(awaiting_keys(ec1) && pq_key_epoch_of(ec1) == 1, 20);
        let (_, set_nodes, _) = key_set_of(ec1);
        assert!(set_nodes.is_empty(), 24); // no key set before AWAIT_KEYS ends
        touch(ec1); // AWAIT_KEYS -> START_DKRS
        assert!(!awaiting_keys(ec1), 21);
        let (set_label, set_nodes, set_pins) = key_set_of(ec1);
        assert!(set_label == 1 && set_nodes == four && set_pins == vector[1, 1, 1, 1], 25);
        touch(ec1); // no DKRs
        touch(ec1); // creates the pq_dkg
        touch(ec1); // -> AWAIT
        let pq = Session[ec1].dkgs[0];
        assert!(pq_dkg::is_session(pq) && !dkg::is_session(pq), 0);
        touch(ec1);
        assert!(!completed(ec1), 1);
        range(0, 5).for_each(|_| pq_dkg::touch(pq));
        let vss = pq_dkg::vss_sessions_for_testing(pq);
        assert!(pq_vss::threshold(vss[0]) == 2, 2); // derived from n = 4, not 3
        assert!(pq_vss::recipient_key_epochs(vss[0]) == vector[1, 1, 1, 1], 22);
        range(0, 4).for_each(|i| pq_vss::deal_and_ack_for_testing(&ws[i], vss[i], &ws));
        pq_dkg::touch(pq); // every session closed: DONE with Q = all four
        touch(ec1);
        assert!(completed(ec1) && !failed(ec1) && failure_reason(ec1) == 0, 3);
        let (_, _, secrets, _) = results(ec1);
        assert!(secrets == vector[pq], 4);
        assert!(is_pq_secret(pq), 5);

        // Epoch change 2 (label 2): reshare it to 5 nodes, after every node registered key 2.
        register(&ws, vector[0, 1, 2, 3, 4], 2);
        let ec2 = new_session_with_key_epoch(&ace, 2, four, 3, all, 3, 60_000_000, vector[pq], vector[]);
        touch(ec2); // AWAIT_KEYS -> START_DKRS
        touch(ec2); // creates the pq_dkr
        touch(ec2); // no more DKRs
        touch(ec2); // no DKGs -> AWAIT
        let pq2 = Session[ec2].dkrs[0];
        assert!(pq_dkr::is_session(pq2) && !dkr::completed(pq2), 6);
        range(0, 5).for_each(|_| pq_dkr::touch(pq2));
        let vss2 = pq_dkr::vss_sessions_for_testing(pq2);
        assert!(pq_vss::is_dual(vss2[0]), 10); // old 4 -> new 5
        assert!(pq_vss::recipient_key_epochs(vss2[0]) == range(0, 9).map(|_| 2), 23);
        pq_vss::deal_and_ack_for_testing(&ws[0], vss2[0], &ws);
        pq_vss::deal_and_ack_for_testing(&ws[3], vss2[3], &ws);
        pq_vss::deal_and_ack_for_testing(&ws[1], vss2[1], &ws);
        pq_dkr::touch(pq2); // n - f = 3 succeeded, but dealer 2 is still open: wait
        assert!(pq_dkr::q_rho(pq2).is_empty(), 13);
        timestamp::update_global_time_for_test(
            pq_dkr::vss_start_micros_for_testing(pq2) + pq_vss::dealing_phase_micros(),
        );
        pq_dkr::touch(pq2); // dealing phase over: Q_rho = every success; 2 cancelled
        assert!(pq_dkr::q_rho(pq2) == vector[0, 1, 3] && pq_vss::cancelled(vss2[2]), 11);
        touch(ec2);
        assert!(!completed(ec2), 7); // waiting for t' + f' = 3 matching new-holder digests
        let digest = std::hash::sha3_256(b"x");
        pq_dkr::on_new_holder_digest(&ws[4], pq2, digest);
        pq_dkr::on_new_holder_digest(&ws[1], pq2, digest);
        touch(ec2);
        assert!(!completed(ec2), 12);
        pq_dkr::on_new_holder_digest(&ws[2], pq2, digest);
        touch(ec2);
        assert!(completed(ec2), 8);
        let (nodes, threshold, secrets2, _) = results(ec2);
        assert!(nodes == all && threshold == 3 && secrets2 == vector[pq2], 9);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// A DKG-only transition needs keys from the new committee only: a node only in cur_nodes
    /// does not need a key, and AWAIT_KEYS ends as soon as every node of nxt_nodes has one.
    fun test_dkg_only_needs_no_old_committee_keys(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup_time(&framework);
        let ws = vector[a, b, c, d, e];
        // cur = [a, b, c, d], nxt = [b, c, d, e]: e is only in nxt, a only in cur.
        let nxt = addrs(&ws, 1, 5);
        let ec = new_session_with_key_epoch(&ace, 7, addrs(&ws, 0, 4), 3, nxt, 3, 60_000_000, vector[], vector[pq_request()]);
        assert!(!pq_needs_key(ec, address_of(&ws[0])) && pq_needs_key(ec, address_of(&ws[4])), 0);
        register(&ws, vector[1, 2, 3], 7);
        touch(ec);
        assert!(awaiting_keys(ec) && Session[ec].dkgs.is_empty(), 1); // e missing
        register(&ws, vector[4], 7);
        touch(ec);
        assert!(!awaiting_keys(ec), 2);
        let (_, set_nodes, set_pins) = key_set_of(ec);
        assert!(set_nodes == nxt && set_pins == vector[7, 7, 7, 7], 3);
        create_subsessions(ec);
        let g = Session[ec].dkgs[0];
        range(0, 5).for_each(|_| pq_dkg::touch(g));
        let vss = pq_dkg::vss_sessions_for_testing(g);
        assert!(vss.all(|v| pq_vss::recipient_key_epochs(*v) == vector[7, 7, 7, 7]), 4);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// Resharing a PQ secret also needs the old committee's keys: before the deadline AWAIT_KEYS
    /// waits for a node that is only in cur_nodes, and proceeds when it registers.
    fun test_reshare_waits_for_old_committee_keys(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup_time(&framework);
        let ws = vector[a, b, c, d, e];
        register(&ws, vector[0, 1, 2, 3], 1);
        let four = addrs(&ws, 0, 4);
        let pq = completed_pq_secret(&framework, &ws, four, 1);
        let nxt = addrs(&ws, 1, 5);
        let ec = new_session_with_key_epoch(&ace, 2, four, 3, nxt, 3, 60_000_000, vector[pq], vector[]);
        assert!(pq_needs_key(ec, address_of(&ws[0])) && pq_needs_key(ec, address_of(&ws[4])), 0);
        register(&ws, vector[1, 2, 3, 4], 2); // everyone but a (old committee only)
        touch(ec);
        assert!(awaiting_keys(ec), 1);
        timestamp::fast_forward_seconds(599);
        touch(ec);
        assert!(awaiting_keys(ec), 2);
        register(&ws, vector[0], 2);
        touch(ec);
        assert!(!awaiting_keys(ec), 3);
        let (_, set_nodes, set_pins) = key_set_of(ec);
        let want_nodes = nxt;
        want_nodes.push_back(address_of(&ws[0]));
        assert!(set_nodes == want_nodes && set_pins == vector[2, 2, 2, 2, 2], 4);
        create_subsessions(ec);
        let r = Session[ec].dkrs[0];
        range(0, 5).for_each(|_| pq_dkr::touch(r));
        let dual = pq_dkr::vss_sessions_for_testing(r);
        assert!(dual.all(|v| pq_vss::recipient_key_epochs(*v) == range(0, 8).map(|_| 2)), 5);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// After the deadline AWAIT_KEYS settles for n - f old and n' - f' new keys (here
    /// n = n' = 4, f = 1). The key set is recorded then, with exactly this attempt's label: the
    /// missing node is NO_KEY in every VSS session of the DKR and the DKG (and cannot ACK), even
    /// though it registers before the sub-sessions are created. A node that registered a later
    /// label too is still pinned at the attempt's label.
    fun test_await_keys_deadline_snapshot_ignores_late_keys(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer,
    ) {
        setup_time(&framework);
        let ws = vector[a, b, c, d];
        register(&ws, vector[0, 1, 2, 3], 1);
        let four = addrs(&ws, 0, 4);
        let pq = completed_pq_secret(&framework, &ws, four, 1);
        let ec = new_session_with_key_epoch(&ace, 2, four, 3, four, 3, 60_000_000, vector[pq], vector[pq_request()]);
        register(&ws, vector[0, 1, 2], 2);
        touch(ec);
        register(&ws, vector[2], 3);
        touch(ec);
        assert!(awaiting_keys(ec), 0); // d has only its old key 1
        timestamp::fast_forward_seconds(600);
        touch(ec); // deadline: 3 of 4 in both committees = n - f
        assert!(!awaiting_keys(ec) && !failed(ec), 1);
        let no_key = pq_vss::no_key_epoch();
        let (_, _, set_pins) = key_set_of(ec);
        assert!(set_pins == vector[2, 2, 2, no_key], 6);
        register(&ws, vector[3], 2); // too late: ignored
        create_subsessions(ec);

        let r = Session[ec].dkrs[0];
        range(0, 5).for_each(|_| pq_dkr::touch(r));
        let dual = pq_dkr::vss_sessions_for_testing(r);
        assert!(dual.length() == 4, 2);
        let want_dual = vector[2, 2, 2, no_key, 2, 2, 2, no_key];
        assert!(dual.all(|v| pq_vss::recipient_key_epochs(*v) == want_dual), 3);

        let g = Session[ec].dkgs[0];
        range(0, 5).for_each(|_| pq_dkg::touch(g));
        let single = pq_dkg::vss_sessions_for_testing(g);
        assert!(single.all(|v| pq_vss::recipient_key_epochs(*v) == vector[2, 2, 2, no_key]), 4);

        // d is NO_KEY: the ACK helper skips it, so the dealer must reveal d's opening.
        pq_vss::deal_and_ack_for_testing(&ws[0], single[0], &ws);
        assert!(!pq_vss::completed(single[0]), 5);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30012, location = ace::pq_vss)]
    /// A holder whose position is NO_KEY cannot ACK (it received no ciphertext).
    fun test_unpinned_holder_cannot_ack(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer,
    ) {
        setup_time(&framework);
        let ws = vector[a, b, c, d];
        register(&ws, vector[0, 1, 2, 3], 1);
        let four = addrs(&ws, 0, 4);
        let ec = new_session_with_key_epoch(&ace, 2, four, 3, four, 3, 60_000_000, vector[], vector[pq_request()]);
        register(&ws, vector[0, 1, 2], 2);
        timestamp::fast_forward_seconds(600);
        create_subsessions(ec);
        let g = Session[ec].dkgs[0];
        range(0, 5).for_each(|_| pq_dkg::touch(g));
        let v = pq_dkg::vss_sessions_for_testing(g)[0];
        pq_vss::deal_dummy_for_testing(&ws[0], v);
        pq_vss::on_share_holder_ack(&ws[3], v);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// Below n' - f' new keys at the AWAIT_KEYS deadline: FAILED (reason 1), no sub-session. Here
    /// n' = 5, f' = 1 and only 3 registered. A key under another label does not count. FAILED is
    /// terminal: a key registered afterwards changes nothing.
    fun test_await_keys_below_threshold_fails(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup_time(&framework);
        let ws = vector[a, b, c, d, e];
        let ec = new_session_with_key_epoch(&ace, 4, addrs(&ws, 0, 4), 3, addrs(&ws, 0, 5), 3, 60_000_000, vector[], vector[pq_request()]);
        register(&ws, vector[0, 1, 2], 4);
        register(&ws, vector[3], 3); // wrong label
        timestamp::fast_forward_seconds(599);
        touch(ec);
        assert!(awaiting_keys(ec) && !failed(ec), 0);
        timestamp::fast_forward_seconds(1);
        touch(ec);
        assert!(failed(ec) && failure_reason(ec) == 1 && !awaiting_keys(ec) && !completed(ec), 1);
        assert!(Session[ec].dkgs.is_empty() && Session[ec].dkrs.is_empty(), 2);
        register(&ws, vector[3, 4], 4);
        range(0, 3).for_each(|_| touch(ec));
        assert!(failed(ec) && Session[ec].dkgs.is_empty(), 3);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5, f = @0xa6)]
    /// Resharing needs n - f old-committee keys at the deadline, even if the new committee is
    /// complete. cur = [a, b, c, d] (n = 4, f = 1). Attempt 2 (nxt = [b, c, d, e]): a is missing,
    /// old 3 of 4: proceeds. Attempt 3 (nxt = [c, d, e, f]): a and b missing, old 2 of 4: FAILED.
    fun test_await_keys_old_committee_threshold(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer, e: signer, f: signer,
    ) {
        setup_time(&framework);
        let ws = vector[a, b, c, d, e, f];
        register(&ws, vector[0, 1, 2, 3], 1);
        let cur = addrs(&ws, 0, 4);
        let pq = completed_pq_secret(&framework, &ws, cur, 1);
        let ec = new_session_with_key_epoch(&ace, 2, cur, 3, addrs(&ws, 1, 5), 3, 60_000_000, vector[pq], vector[]);
        register(&ws, vector[1, 2, 3, 4], 2);
        touch(ec);
        assert!(awaiting_keys(ec), 0); // before the deadline it waits for a
        let ec3 = new_session_with_key_epoch(&ace, 3, cur, 3, addrs(&ws, 2, 6), 3, 60_000_000, vector[pq], vector[]);
        register(&ws, vector[2, 3, 4, 5], 3);
        timestamp::fast_forward_seconds(600);
        touch(ec);
        assert!(!awaiting_keys(ec) && !failed(ec), 1);
        touch(ec3);
        assert!(failed(ec3) && failure_reason(ec3) == 1, 2);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10001, location = Self)]
    /// `results` aborts on a FAILED attempt.
    fun test_results_aborts_on_failed(framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer) {
        setup_time(&framework);
        let ws = vector[a, b, c, d];
        let four = addrs(&ws, 0, 4);
        let ec = new_session_with_key_epoch(&ace, 1, four, 3, four, 3, 60_000_000, vector[], vector[pq_request()]);
        timestamp::fast_forward_seconds(600);
        touch(ec);
        assert!(failed(ec), 0);
        results(ec);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// A failed sub-session moves the attempt to FAILED (reason 2) and cancels every other
    /// unfinished PQ sub-session (and their VSS sessions). Here the first of two PQ DKGs fails:
    /// 2 of its 4 dealers are proven faulty, leaving fewer than n - f = 3 possible dealings.
    fun test_subsession_failure_fails_attempt(framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer) {
        setup_time(&framework);
        let ws = vector[a, b, c, d];
        register(&ws, vector[0, 1, 2, 3], 1);
        let four = addrs(&ws, 0, 4);
        let ec = new_session_with_key_epoch(&ace, 1, four, 3, four, 3, 60_000_000, vector[], vector[pq_request(), pq_request()]);
        create_subsessions(ec);
        let g0 = Session[ec].dkgs[0];
        let g1 = Session[ec].dkgs[1];
        range(0, 5).for_each(|_| { pq_dkg::touch(g0); pq_dkg::touch(g1) });
        let vss0 = pq_dkg::vss_sessions_for_testing(g0);
        let vss1 = pq_dkg::vss_sessions_for_testing(g1);
        range(0, 2).for_each(|i| fail_dealer(&ws[i], vss0[i], &ws));
        pq_dkg::touch(g0);
        assert!(pq_dkg::failed(g0) && !pq_dkg::failed(g1), 0);
        touch(ec);
        assert!(failed(ec) && failure_reason(ec) == 2, 1);
        assert!(pq_dkg::failed(g1), 2);
        assert!(vss1.all(|v| pq_vss::cancelled(*v)), 3);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// An attempt not DONE `TRANSITION_DEADLINE_MICROS` after creation moves to FAILED
    /// (reason 3) at the next `touch` or `check_failed`, and its sub-sessions are cancelled.
    fun test_overall_deadline_fails_attempt(framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer) {
        setup_time(&framework);
        let ws = vector[a, b, c, d];
        register(&ws, vector[0, 1, 2, 3], 1);
        let four = addrs(&ws, 0, 4);
        let start = timestamp::now_microseconds();
        let ec = new_session_with_key_epoch(&ace, 1, four, 3, four, 3, 60_000_000, vector[], vector[pq_request()]);
        let (key_deadline, total_deadline) = deadlines_micros(ec);
        assert!(key_deadline == start + KEY_WAIT_DEADLINE_MICROS && total_deadline == start + TRANSITION_DEADLINE_MICROS, 0);
        create_subsessions(ec);
        let g = Session[ec].dkgs[0];
        range(0, 5).for_each(|_| pq_dkg::touch(g));
        let vss = pq_dkg::vss_sessions_for_testing(g);
        // One dealing of n - f = 3, and nobody touches the DKG after its dealing phase
        // (20 minutes), so it never moves to FAIL by itself: the overall deadline catches it.
        pq_vss::deal_and_ack_for_testing(&ws[0], vss[0], &ws);
        pq_dkg::touch(g);
        timestamp::fast_forward_seconds(3599);
        touch(ec);
        assert!(!check_failed(ec) && !failed(ec), 1);
        timestamp::fast_forward_seconds(1);
        assert!(!failed(ec), 2); // the view reports the recorded state
        assert!(check_failed(ec), 3);
        assert!(failed(ec) && failure_reason(ec) == 3, 4);
        assert!(pq_dkg::failed(g) && vss.all(|v| pq_vss::cancelled(*v) || pq_vss::completed(*v)), 5);
        touch(ec);
        assert!(failed(ec) && !completed(ec), 6);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3)]
    /// A BLS-only transition (no PQ secret involved) skips AWAIT_KEYS and records no label, even
    /// when no node has a PQ key at all. It still has the overall deadline; the legacy
    /// constructor's sessions have none.
    fun test_bls_only_transition_skips_await_keys(framework: signer, ace: signer, a: signer, b: signer, c: signer) {
        setup_time(&framework);
        let ws = vector[a, b, c];
        let nodes = addrs(&ws, 0, 3);
        let ec = new_session_with_key_epoch(&ace, 5, nodes, 2, nodes, 2, 60_000_000, vector[], vector[]);
        assert!(!awaiting_keys(ec) && pq_key_epoch_of(ec) == 0 && !pq_needs_key(ec, address_of(&ws[0])), 0);
        let (_, total) = deadlines_micros(ec);
        assert!(total == TRANSITION_DEADLINE_MICROS, 3);
        touch(ec); // no DKRs -> START_DKGS
        touch(ec); // no DKGs -> AWAIT
        touch(ec); // -> DONE
        assert!(completed(ec), 1);
        // DONE is not affected by the deadline.
        timestamp::fast_forward_seconds(7200);
        assert!(!check_failed(ec) && completed(ec), 4);
        // The legacy constructor behaves the same for BLS-only transitions, without deadlines.
        let legacy = new_session(&ace, nodes, 2, nodes, 2, 60_000_000, vector[], vector[]);
        let (legacy_keys, legacy_total) = deadlines_micros(legacy);
        assert!(legacy_keys == 0 && legacy_total == 0, 5);
        touch(legacy);
        touch(legacy);
        touch(legacy);
        assert!(completed(legacy) && pq_key_epoch_of(legacy) == 0, 2);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10002, location = Self)]
    /// The legacy constructor has no key label, so it refuses PQ transitions.
    fun test_legacy_constructor_rejects_pq(framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer) {
        setup_time(&framework);
        let ws = vector[a, b, c, d];
        let four = addrs(&ws, 0, 4);
        new_session(&ace, four, 3, four, 3, 60_000_000, vector[], vector[pq_request()]);
    }

    #[test(framework = @0x1, ace = @0xcafe)]
    #[expected_failure(abort_code = 0x10003, location = Self)]
    /// Label 0 is the bootstrap label and cannot name an attempt.
    fun test_key_epoch_zero_rejected(framework: signer, ace: signer) {
        setup_time(&framework);
        new_session_with_key_epoch(&ace, 0, vector[@0xa1], 1, vector[@0xa1], 1, 60_000_000, vector[], vector[]);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3)]
    #[expected_failure(abort_code = 0x10004, location = Self)]
    /// A PQ secret needs a committee of 4..20 nodes.
    fun test_pq_committee_too_small_rejected(framework: signer, ace: signer, a: signer, b: signer, c: signer) {
        setup_time(&framework);
        let ws = vector[a, b, c];
        let three = addrs(&ws, 0, 3);
        new_session_with_key_epoch(&ace, 1, three, 2, three, 2, 60_000_000, vector[], vector[pq_request()]);
    }
}
