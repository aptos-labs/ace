// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// An epoch change: reshares `secrets_to_reshare` and creates `new_secret_requests` for
/// `nxt_nodes`, starting from the network's current epoch (`ace::epoch_state`: its committee, and
/// the epoch change its shares are held under) and applying its own end to it: DONE starts the
/// new epoch and, if the attempt names another version, hands the network over to it; FAILED rolls
/// back. See docs/auditor/protocols.md §4 and §6.5.
///
/// Each attempt is one session object; its address is the attempt's epoch-change id, which names
/// the attempt's registrations, shares and seeds. A retry after FAILED is a new session, so it
/// needs new registrations. Both committees have 4 to 20 nodes
/// (`pq_vss::committee_size_supported`).
///
/// Registration is per attempt: the session holds, for every node that takes part (`holders`:
/// the new committee, plus the old committee if a secret is reshared), the X-Wing key that node
/// registered for exactly this attempt (`regs`); a node's endpoint is a long-term resource of its
/// own account (`ace_core::worker_config`), not part of the attempt. Nothing a node registers
/// here outlives the epoch its registration set up.
///
/// State machine (`Session.state_code`):
/// - AWAIT_KEYS (4): every holder registers (`register`) a fresh X-Wing epoch key for this
///   attempt. AWAIT_KEYS ends as soon as every holder has registered, or at
///   `KEY_WAIT_DEADLINE_MICROS` if at least n' - f' of `nxt_nodes` (and, if a secret is reshared,
///   n - f of `cur_nodes`) have (f = floor((n-1)/3), `pq_vss::derived_fault_bound`). Below that at
///   the deadline: FAILED. `register` aborts once AWAIT_KEYS is over, so the registrations are
///   final from then on: every sub-session pins exactly them. A holder without a registration
///   is a no-key position in every sub-session: no ciphertext, its share goes through the public
///   reveal path and counts toward the reveal cap f. If the attempt reaches DONE, the new epoch
///   takes the new committee's registered keys, and each member's user endpoint as
///   `worker_config` holds it then: the key is the worker's request-envelope key and the
///   endpoint is where clients reach it.
/// - START_DKRS (0) / START_DKGS (1): one sub-session per `touch`: a `pq_dkr` per secret to
///   reshare (from `cur_nodes`, which hold it under `old_epoch_change`), a `pq_dkg` per new
///   secret. Thresholds are derived from the committee sizes.
/// - AWAIT_SUBSESSION_COMPLETION (2): until every sub-session is DONE.
/// - DONE (3): the attempt has applied `results` to the network.
/// - FAILED (5): entered if AWAIT_KEYS misses its threshold at its deadline, if any sub-session
///   failed, or if the attempt is not DONE within `TRANSITION_DEADLINE_MICROS` of its creation
///   (which also covers sub-sessions that stall without failing). Every unfinished sub-session
///   is cancelled. `results` aborts; `network` stays in the old epoch and may start a new
///   attempt (a new session).
module ace::epoch_change {
    use std::bcs;
    use std::error;
    use std::option::{Self, Option};
    use std::signer::address_of;
    use std::string::{Self, String};
    use aptos_framework::event;
    use aptos_framework::object::{Self, ExtendRef};
    use aptos_framework::timestamp;
    use aptos_std::bcs_stream;
    use ace::pke::{Self, EncryptionKey};
    use ace::epoch_state;
    use ace::pq_dkg;
    use ace_core::worker_config;
    use ace::pq_dkr;
    use ace::pq_vss::{Self, HolderInfo};
    use ace::secret_usage::{Self, Secret, SecretRequest};

    const E_SESSION_NOT_COMPLETED: u64 = 1;
    /// `register` outside AWAIT_KEYS.
    const E_NOT_AWAITING_KEYS: u64 = 2;
    /// The caller is not a holder of this attempt.
    const E_NOT_A_HOLDER: u64 = 3;
    /// A committee is outside [4, 20].
    const E_COMMITTEE_SIZE_UNSUPPORTED: u64 = 4;
    /// The caller already registered for this attempt.
    const E_ALREADY_REGISTERED: u64 = 5;
    /// `reg_data` is not a BCS `RegData`, or has trailing bytes.
    const E_MALFORMED_REG_DATA: u64 = 6;
    /// The key is not an X-Wing (PKE scheme 2) key.
    const E_REQUIRES_XWING: u64 = 7;

    const STATE__START_DKRS: u8 = 0;
    const STATE__START_DKGS: u8 = 1;
    const STATE__AWAIT_SUBSESSION_COMPLETION: u8 = 2;
    const STATE__DONE: u8 = 3;
    /// Waiting for the holders' registrations (see module docs).
    const STATE__AWAIT_KEYS: u8 = 4;
    /// The attempt was abandoned (see module docs). Terminal.
    const STATE__FAILED: u8 = 5;

    /// `Session.failure` values.
    const FAILURE__NONE: u8 = 0;
    /// AWAIT_KEYS reached its deadline below n' - f' new (or n - f old) registrations.
    const FAILURE__KEYS: u8 = 1;
    /// A sub-session failed.
    const FAILURE__SUBSESSION: u8 = 2;
    /// Not DONE within `TRANSITION_DEADLINE_MICROS`.
    const FAILURE__DEADLINE: u8 = 3;


    /// How long AWAIT_KEYS waits for every holder's registration before it settles for n - f of
    /// each required committee (or fails). A node registers with one transaction as soon as it
    /// sees the attempt; 10 minutes covers a node restart or an RPC outage with a wide margin,
    /// and the wait ends early once everyone has registered.
    const KEY_WAIT_DEADLINE_MICROS: u64 = 600_000_000;

    /// Overall deadline of an attempt, from its creation (AWAIT_KEYS included). The slowest
    /// expected transition (n = n' = 20, a few secrets: ~39 MB per old node per DKR, plus up to
    /// f public reveals of ~11 transactions each per dealing) takes about 35 minutes in the
    /// worst case: the 10-minute key wait, a dealing phase of at most
    /// `pq_vss::dealing_phase_micros()` (20 minutes), and a few minutes for masked openings and
    /// digests. One hour leaves a margin for restarts and RPC outages while bounding how long a
    /// stalled sub-session can hold the network in the old epoch before a retry.
    const TRANSITION_DEADLINE_MICROS: u64 = 3_600_000_000;

    /// `registrations_bcs`: the holders and their registrations, aligned. A registration is a
    /// `pq_vss::HolderInfo`: the node's X-Wing key for the epoch this attempt sets up and where
    /// it serves requests and peer pulls during that epoch (docs/auditor/wire-formats.md §5.7).
    struct Registrations has drop {
        holders: vector<address>,
        regs: vector<Option<HolderInfo>>,
    }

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
        /// The nodes that must register: `nxt_nodes`, then the nodes only in `cur_nodes` if a
        /// secret is reshared.
        holders: vector<address>,
        /// regs[i]: holders[i]'s registration, none until it registers. Final once AWAIT_KEYS
        /// is over.
        regs: vector<Option<HolderInfo>>,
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

    /// Create an epoch-change attempt from the current epoch (its committee, and the secrets it
    /// holds under the epoch change that set it up) to `nxt_nodes` for `nxt_epoch_duration_micros`,
    /// resharing `secrets_to_reshare` and creating `new_secret_requests`. `next_version` runs the
    /// network after it (`@ace`: this version, else the attempt hands over to it when it ends).
    /// `triggering_proposal_idx`: the proposal slot it answers, if any. The returned session address
    /// is the attempt's epoch-change id. It starts in AWAIT_KEYS (see module docs), and the network
    /// records it as the running epoch change. Package-only: `network` calls it for a passed
    /// proposal or a scheduled resharing. Anyone who could call it could install any committee and
    /// next version, and have the current committee reshare the secrets to it.
    public(package) fun new_attempt(
        triggering_proposal_idx: Option<u64>,
        next_version: address,
        nxt_nodes: vector<address>,
        nxt_epoch_duration_micros: u64,
        secrets_to_reshare: vector<Secret>,
        new_secret_requests: vector<SecretRequest>,
    ): address {
        let cur_nodes = epoch_state::cur_nodes();
        let old_epoch_change = epoch_state::epoch_change();
        assert_committee_size(cur_nodes.length());
        assert_committee_size(nxt_nodes.length());
        new_secret_requests.for_each_ref(|request| secret_usage::validate_request(request));
        let holders = nxt_nodes;
        if (!secrets_to_reshare.is_empty()) {
            cur_nodes.for_each_ref(|n| {
                if (!holders.contains(n)) holders.push_back(*n);
            });
        };
        let caller = epoch_state::version_signer();
        let caller_addr = address_of(&caller);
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
            state_code: STATE__AWAIT_KEYS,
            dkgs: vector[],
            dkrs: vector[],
            start_micros: timestamp::now_microseconds(),
            regs: holders.map_ref(|_| option::none()),
            holders,
            failure: FAILURE__NONE,
        });
        move_to(&object_signer, SignerStore { extend_ref: object_ref.generate_extend_ref() });
        epoch_state::begin_epoch_change(triggering_proposal_idx, session_addr, next_version);
        session_addr
    }

    fun assert_committee_size(n: u64) {
        assert!(pq_vss::committee_size_supported(n), error::invalid_argument(E_COMMITTEE_SIZE_UNSUPPORTED));
    }

    /// A holder registers its X-Wing key for the attempt `session_addr`, while it is in
    /// AWAIT_KEYS. `reg_data` = BCS `HolderInfo { pk: pke::EncryptionKey }` (X-Wing only). Its
    /// endpoint is not part of it: that is a long-term resource of its account
    /// (`ace_core::worker_config`). Once per holder per attempt. Aborts unless this version is live.
    public entry fun register(worker: &signer, session_addr: address, reg_data: vector<u8>) {
        epoch_state::assert_live();
        let session = &mut Session[session_addr];
        assert!(session.state_code == STATE__AWAIT_KEYS, error::invalid_state(E_NOT_AWAITING_KEYS));
        let (found, idx) = session.holders.index_of(&address_of(worker));
        assert!(found, error::permission_denied(E_NOT_A_HOLDER));
        assert!(session.regs[idx].is_none(), error::invalid_argument(E_ALREADY_REGISTERED));
        session.regs[idx] = option::some(parse_reg_data(reg_data));
    }

    fun parse_reg_data(bytes: vector<u8>): HolderInfo {
        let s = bcs_stream::new(bytes);
        let info = pq_vss::deserialize_holder_info(&mut s);
        assert!(!bcs_stream::has_remaining(&mut s), error::invalid_argument(E_MALFORMED_REG_DATA));
        let pk = pq_vss::holder_info_key(&info);
        assert!(pke::get_enc_key_scheme(&pk) == pke::scheme_xwing(), error::invalid_argument(E_REQUIRES_XWING));
        info
    }

    /// How many of `nodes` have registered.
    fun reg_count(session: &Session, nodes: &vector<address>): u64 {
        let count = 0;
        nodes.for_each_ref(|n| if (is_registered(session, n)) count += 1);
        count
    }

    fun is_registered(session: &Session, node: &address): bool {
        let (found, i) = session.holders.index_of(node);
        found && session.regs[i].is_some()
    }

    /// The registration of each of `nodes`, `none` for a node that did not register: what the
    /// attempt's sub-sessions carry.
    fun infos(session: &Session, nodes: &vector<address>): vector<Option<HolderInfo>> {
        nodes.map_ref(|n| {
            let (found, i) = session.holders.index_of(n);
            if (found) session.regs[i] else option::none()
        })
    }

    /// AWAIT_KEYS: returns (proceed, fail). proceed: every holder registered, or the deadline
    /// passed with enough registrations. fail: the deadline passed without enough.
    fun keys_decision(session: &Session, now: u64): (bool, bool) {
        let n_nxt = session.nxt_nodes.length();
        let nxt_fresh = reg_count(session, &session.nxt_nodes);
        let (cur_all, cur_enough) = if (!session.secrets_to_reshare.is_empty()) {
            let n = session.cur_nodes.length();
            let cur_fresh = reg_count(session, &session.cur_nodes);
            (cur_fresh == n, cur_fresh + pq_vss::derived_fault_bound(n) >= n)
        } else {
            (true, true)
        };
        if (nxt_fresh == n_nxt && cur_all) return (true, false);
        if (now < session.start_micros + KEY_WAIT_DEADLINE_MICROS) return (false, false);
        let enough = nxt_fresh + pq_vss::derived_fault_bound(n_nxt) >= n_nxt && cur_enough;
        (enough, !enough)
    }

    /// Advances the attempt by one step (module docs); when it ends, applies its result to the
    /// network (DONE: the new epoch starts, and the network hands over if the attempt named another
    /// version; FAILED: the network stays in its epoch and may start a new attempt). `network::touch`
    /// calls it while the attempt runs; anyone may call it while this version is live.
    public fun touch(session_addr: address) {
        epoch_state::assert_live();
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
        let (proceed, fail_now) = keys_decision(&Session[session_addr], now);
        if (proceed) {
            Session[session_addr].state_code = STATE__START_DKRS;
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
            session.cur_nodes, session.nxt_nodes, session_addr,
            infos(session, &session.cur_nodes), infos(session, &session.nxt_nodes),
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
            secret_usage::request_note(request), session_addr, infos(session, &session.nxt_nodes),
        );
        session.dkgs.push_back(dkg);
    }

    fun check_subsessions(session_addr: address) {
        let session = &Session[session_addr];
        if (session.dkrs.any(|r| pq_dkr::failed(*r)) || session.dkgs.any(|g| pq_dkg::failed(*g))) {
            fail(session_addr, FAILURE__SUBSESSION);
        } else if (session.dkrs.all(|r| pq_dkr::completed(*r)) && session.dkgs.all(|g| pq_dkg::completed(*g))) {
            Session[session_addr].state_code = STATE__DONE;
            apply_result(session_addr);
        }
    }

    /// The attempt is DONE: the network starts the new epoch it set up.
    fun apply_result(session_addr: address) {
        let (nodes, secrets, duration) = results(session_addr);
        let (endpoints, keys) = registrations_of(session_addr, &nodes);
        epoch_state::finish_epoch_change(session_addr, nodes, endpoints, keys, secrets, duration);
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
        epoch_state::roll_back(session_addr);
    }

    /// Whether the attempt is FAILED. First applies the overall deadline: an attempt that is
    /// neither DONE nor FAILED `TRANSITION_DEADLINE_MICROS` after its creation moves to FAILED
    /// here (`network::touch` calls this, so the network rolls back even if the attempt makes no
    /// progress). Package-only; its callers check that this version is live.
    public(package) fun check_failed(session_addr: address): bool {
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

    #[view]
    /// True iff the attempt is DONE.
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
    /// Whether `node` must register for `session_addr`: it is in `nxt_nodes`, or in `cur_nodes`
    /// and a secret is reshared.
    public fun must_register(session_addr: address, node: address): bool {
        Session[session_addr].holders.contains(&node)
    }

    #[view]
    /// Whether `node` has registered for `session_addr`.
    public fun registered(session_addr: address, node: address): bool {
        is_registered(&Session[session_addr], &node)
    }

    #[view]
    /// The attempt's holders.
    public fun holders(session_addr: address): vector<address> {
        Session[session_addr].holders
    }

    #[view]
    /// BCS `Registrations { holders, regs }`: every holder and its registration, if any
    /// (docs/auditor/wire-formats.md §5.7). Final once AWAIT_KEYS is over.
    public fun registrations_bcs(session_addr: address): vector<u8> {
        let session = &Session[session_addr];
        bcs::to_bytes(&Registrations { holders: session.holders, regs: session.regs })
    }

    /// (endpoint, key) of each of `nodes`: the endpoint is the one the node registered in
    /// `ace_core::worker_config` (`none` if it registered none), the key the one it registered
    /// with this attempt (`none` where it did not).
    public fun registrations_of(session_addr: address, nodes: &vector<address>): (vector<Option<String>>, vector<Option<EncryptionKey>>) {
        let session = &Session[session_addr];
        let regs = infos(session, nodes);
        let endpoints = nodes.map_ref(|n| worker_config::user_endpoint_of(*n));
        let keys = regs.map_ref(|r: &Option<HolderInfo>| {
            if (r.is_some()) option::some(pq_vss::holder_info_key(r.borrow())) else option::none()
        });
        (endpoints, keys)
    }

    #[view]
    /// True while the session waits for registrations (AWAIT_KEYS).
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
    /// BCS registration data for tests: a dummy X-Wing key tweaked by `tweak`.
    public fun test_reg_data(tweak: u8): vector<u8> {
        let pk = pke::enc_key_from_bytes(pke::test_xwing_ek_bytes(tweak));
        bcs::to_bytes(&pq_vss::new_holder_info(pk))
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
