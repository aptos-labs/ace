/// An epoch change: reshares `secrets_to_reshare` and creates `new_secret_requests` for
/// `nxt_nodes`.
///
/// ## Post-quantum epoch keys (AWAIT_KEYS)
///
/// Each worker has exactly one X-Wing key per epoch (`pq_share_key`). PQ subsessions (`pq_dkr`,
/// `pq_dkg`) deal the new epoch's shares encrypted to those keys, so they must be fresh: when a
/// transition attempt starts, every node samples a new epoch seed and registers its key under
/// this attempt's label `key_epoch` (assigned by the caller from a monotonic transition counter,
/// unique per attempt, so a retry after an abandoned attempt needs new keys; it is not the epoch
/// number). The subsessions pin only keys with a label >= `key_epoch`; a stale key is never
/// pinned. A session created by `new_session_with_key_epoch` whose transition involves at least
/// one PQ secret therefore starts in AWAIT_KEYS: it creates no subsession until every node of
/// `cur_nodes` and of `nxt_nodes` has a key labelled >= `key_epoch`, or until
/// `KEY_WAIT_DEADLINE_MICROS` has passed and at least n - f of `cur_nodes` and n' - f' of
/// `nxt_nodes` have one (f = floor((n-1)/3), the PQ fault bound). A node without a fresh key then
/// gets no ciphertext in the PQ subsessions, cannot ACK, and is served by the VSS reveal path,
/// counting toward the per-segment reveal cap. If the attempt reaches DONE, the same key is the
/// worker's request-envelope key for the new epoch (`network` records the label). BLS-only
/// transitions skip AWAIT_KEYS and carry no label.
///
/// A FAILED exit (abandoned attempt; not implemented yet) would hook into `touch`: AWAIT_KEYS
/// below threshold at the deadline, any failed subsession in AWAIT_SUBSESSION_COMPLETION, or an
/// overall deadline measured from `PqKeyEpoch.wait_start_micros`. AWAIT_KEYS never aborts.
module ace::epoch_change {
    use ace::dkr;
    use aptos_framework::object::{Self, ExtendRef};
    use ace::dkg;
    use ace::group;
    use ace::pq_dkg;
    use ace::pq_dkr;
    use ace::pq_share_key;
    use ace::secret_usage;
    use aptos_framework::timestamp;
    use std::error;

    const E_SESSION_NOT_COMPLETED: u64 = 1;
    /// The transition involves a PQ secret, which needs a key label: use
    /// `new_session_with_key_epoch`.
    const E_PQ_REQUIRES_KEY_EPOCH: u64 = 2;
    /// `key_epoch` must be in [1, u64::MAX - 1] (0 is the bootstrap label, u64::MAX is reserved).
    const E_INVALID_KEY_EPOCH: u64 = 3;

    const STATE__START_DKRS: u8 = 0;
    const STATE__START_DKGS: u8 = 1;
    const STATE__AWAIT_SUBSESSION_COMPLETION: u8 = 2;
    const STATE__DONE: u8 = 3;
    /// Waiting for fresh PQ share keys (see module docs). Numbered after DONE so the existing
    /// codes are unchanged.
    const STATE__AWAIT_KEYS: u8 = 4;

    /// How long AWAIT_KEYS waits for every node's fresh key before it settles for n - f of each
    /// committee. A node registers its key with one transaction as soon as it sees the
    /// transition; 10 minutes covers a node restart or an RPC outage with a wide margin, and the
    /// wait ends early once every key is present.
    const KEY_WAIT_DEADLINE_MICROS: u64 = 600_000_000;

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

    /// Present on sessions created by `new_session_with_key_epoch` that involve a PQ secret (a
    /// separate resource so the `Session` layout stays upgrade-compatible).
    struct PqKeyEpoch has key {
        /// This attempt's key label: PQ subsessions pin only share keys labelled >= this.
        key_epoch: u64,
        /// When the session was created (start of AWAIT_KEYS).
        wait_start_micros: u64,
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
    /// requested), it starts in AWAIT_KEYS (see module docs) and its PQ subsessions pin only share
    /// keys labelled >= `key_epoch`. A BLS-only transition starts directly in START_DKRS, as with
    /// `new_session`, and records no label.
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
        let state_code = if (pq) STATE__AWAIT_KEYS else STATE__START_DKRS;
        let (session_addr, object_signer) = create(
            caller, cur_nodes, cur_threshold, nxt_nodes, nxt_threshold, nxt_epoch_duration_micros,
            secrets_to_reshare, new_secret_requests, state_code,
        );
        if (pq) {
            move_to(&object_signer, PqKeyEpoch { key_epoch, wait_start_micros: timestamp::now_microseconds() });
        };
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

    /// Whether AWAIT_KEYS may end: every node of both committees has a share key with
    /// key_epoch >= `key_epoch`, or the deadline has passed and at least n - f of each committee
    /// do (f = floor((n-1)/3)).
    fun fresh_keys_ready(cur_nodes: &vector<address>, nxt_nodes: &vector<address>, key_epoch: u64, deadline_passed: bool): bool {
        let cur_fresh = num_fresh_keys(cur_nodes, key_epoch);
        let nxt_fresh = num_fresh_keys(nxt_nodes, key_epoch);
        let n = cur_nodes.length();
        let n_nxt = nxt_nodes.length();
        if (cur_fresh == n && nxt_fresh == n_nxt) return true;
        deadline_passed && cur_fresh + pq_fault_bound(n) >= n && nxt_fresh + pq_fault_bound(n_nxt) >= n_nxt
    }

    fun num_fresh_keys(nodes: &vector<address>, key_epoch: u64): u64 {
        let count = 0;
        nodes.for_each_ref(|node| {
            if (pq_share_key::has_key(*node) && pq_share_key::latest_key_epoch(*node) >= key_epoch) count += 1;
        });
        count
    }

    /// floor((n-1)/3), as `pq_vss::derived_fault_bound`, but defined for every n (the current
    /// committee of a DKG-only transition need not be a valid PQ committee).
    fun pq_fault_bound(n: u64): u64 {
        if (n == 0) 0 else (n - 1) / 3
    }

    fun pq_key_epoch(session_addr: address): u64 {
        assert!(exists<PqKeyEpoch>(session_addr), error::invalid_state(E_PQ_REQUIRES_KEY_EPOCH));
        PqKeyEpoch[session_addr].key_epoch
    }

    #[randomness]
    entry fun touch(session_addr: address) {
        let session = &mut Session[session_addr];
        if (session.state_code == STATE__AWAIT_KEYS) {
            let wait = &PqKeyEpoch[session_addr];
            let deadline_passed = timestamp::now_microseconds() >= wait.wait_start_micros + KEY_WAIT_DEADLINE_MICROS;
            if (fresh_keys_ready(&session.cur_nodes, &session.nxt_nodes, wait.key_epoch, deadline_passed)) {
                session.state_code = STATE__START_DKRS;
            }
        } else if (session.state_code == STATE__START_DKRS) {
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
                pq_dkr::new_session(&caller, secret, session.nxt_nodes, pq_key_epoch(session_addr))
            } else {
                dkr::new_session(&caller, secret, session.nxt_nodes, session.nxt_threshold)
            };
            session.dkrs.push_back(dkr);
        } else if (session.state_code == STATE__START_DKGS) {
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
                    pq_key_epoch(session_addr),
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
        } else if (session.state_code == STATE__AWAIT_SUBSESSION_COMPLETION) {
            let all_dkr_completed = session.dkrs.all(|dkr| dkr::completed(*dkr) || pq_dkr::completed(*dkr));
            let all_dkg_completed = session.dkgs.all(|dkg| dkg::completed(*dkg) || pq_dkg::completed(*dkg));
            if (all_dkr_completed && all_dkg_completed) {
                session.state_code = STATE__DONE;
            }
        }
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
    /// This attempt's PQ key label (`pq_share_key` key_epoch), or 0 if the session has none
    /// (BLS-only, or created by the legacy `new_session`). Nodes of `cur_nodes` and `nxt_nodes`
    /// register their epoch key under it as soon as they see the session.
    public fun pq_key_epoch_of(session_addr: address): u64 {
        if (exists<PqKeyEpoch>(session_addr)) PqKeyEpoch[session_addr].key_epoch else 0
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
    use ace::pq_vss;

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
        secret_usage::new_request(secret_usage::usage_pilvi_dprf_12544_q318(), utf8(b"pq"))
    }

    #[test_only]
    /// A completed pq_dkg among `nodes` whose VSS sessions pin labels >= `label` (dealers 0 and 1
    /// complete; every holder ACKs).
    fun completed_pq_secret(framework: &signer, ws: &vector<signer>, nodes: vector<address>, label: u64): address {
        let n = nodes.length();
        let pq = pq_dkg::new_session(framework, nodes, secret_usage::usage_pilvi_dprf_12544_q318(), utf8(b"pq"), label);
        range(0, n + 1).for_each(|_| pq_dkg::touch(pq));
        let vss = pq_dkg::vss_sessions_for_testing(pq);
        pq_vss::deal_and_ack_for_testing(&ws[0], vss[0], ws);
        pq_vss::deal_and_ack_for_testing(&ws[1], vss[1], ws);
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

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// A PQ secret request goes to pq_dkg (threshold derived, nxt_threshold ignored); resharing
    /// it goes to pq_dkr; the epoch change waits for both. Every transition attempt has its own
    /// key label.
    fun test_epoch_change_dispatches_pq_secrets(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup_time(&framework);
        let ws = vector[a, b, c, d, e];
        register(&ws, vector[0, 1, 2, 3, 4], 1);
        let all = addrs(&ws, 0, 5);
        let four = addrs(&ws, 0, 4);

        // Epoch change 1 (label 1): create a PQ secret on 4 nodes. nxt_threshold = 3 is the BLS
        // value. Every key is already fresh, so AWAIT_KEYS ends on the first touch.
        let ec1 = new_session_with_key_epoch(&ace, 1, four, 3, four, 3, 60_000_000, vector[], vector[pq_request()]);
        assert!(awaiting_keys(ec1) && pq_key_epoch_of(ec1) == 1, 20);
        touch(ec1); // AWAIT_KEYS -> START_DKRS
        assert!(!awaiting_keys(ec1), 21);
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
        pq_vss::deal_and_ack_for_testing(&ws[0], vss[0], &ws);
        pq_vss::deal_and_ack_for_testing(&ws[1], vss[1], &ws);
        pq_dkg::touch(pq);
        touch(ec1);
        assert!(completed(ec1), 3);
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
        pq_dkr::touch(pq2); // Q_rho = [0, 3] (t = 2 of the old committee); 1 and 2 cancelled
        assert!(pq_dkr::q_rho(pq2) == vector[0, 3], 11);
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
    /// AWAIT_KEYS creates nothing while any node of cur_nodes or nxt_nodes lacks a key labelled
    /// >= the attempt's (before the deadline), and proceeds as soon as the last one registers.
    fun test_await_keys_waits_for_every_key(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup_time(&framework);
        let ws = vector[a, b, c, d, e];
        register(&ws, vector[0, 1, 2, 3, 4], 1);
        // cur = [a, b, c, d], nxt = [b, c, d, e]: e is only in nxt, a only in cur.
        let ec = new_session_with_key_epoch(&ace, 7, addrs(&ws, 0, 4), 3, addrs(&ws, 1, 5), 3, 60_000_000, vector[], vector[pq_request()]);
        range(0, 3).for_each(|_| touch(ec));
        assert!(awaiting_keys(ec) && Session[ec].dkgs.is_empty(), 0);
        register(&ws, vector[1, 2, 3, 4], 7); // everyone but a (old committee only)
        touch(ec);
        assert!(awaiting_keys(ec), 1);
        timestamp::fast_forward_seconds(599);
        touch(ec);
        assert!(awaiting_keys(ec), 2);
        register(&ws, vector[0], 7);
        touch(ec);
        assert!(!awaiting_keys(ec), 3);
        create_subsessions(ec);
        let g = Session[ec].dkgs[0];
        range(0, 5).for_each(|_| pq_dkg::touch(g));
        let vss = pq_dkg::vss_sessions_for_testing(g);
        assert!(vss.all(|v| pq_vss::recipient_key_epochs(*v) == vector[7, 7, 7, 7]), 4);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// After the deadline AWAIT_KEYS settles for n - f old and n' - f' new fresh keys (here
    /// n = n' = 4, f = 1). The DKR and the DKG then pin the fresh keys only; the missing node gets
    /// NO_KEY in every VSS session and cannot ACK. A node that re-registers mid-wait is pinned at
    /// its latest label.
    fun test_await_keys_deadline_at_threshold_and_fresh_pins(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup_time(&framework);
        let ws = vector[a, b, c, d, e];
        register(&ws, vector[0, 1, 2, 3], 1);
        let four = addrs(&ws, 0, 4);
        let pq = completed_pq_secret(&framework, &ws, four, 1);
        let ec = new_session_with_key_epoch(&ace, 2, four, 3, four, 3, 60_000_000, vector[pq], vector[pq_request()]);
        register(&ws, vector[0, 1], 2);
        // c registers this attempt's key, then re-registers mid-wait (labels only increase).
        register(&ws, vector[2], 2);
        touch(ec);
        register(&ws, vector[2], 3);
        touch(ec);
        assert!(awaiting_keys(ec), 0); // d still has only its stale key 1
        timestamp::fast_forward_seconds(600);
        touch(ec); // deadline: 3 of 4 fresh in both committees = n - f
        assert!(!awaiting_keys(ec), 1);
        create_subsessions(ec);

        let no_key = pq_vss::no_key_epoch();
        let r = Session[ec].dkrs[0];
        range(0, 5).for_each(|_| pq_dkr::touch(r));
        let dual = pq_dkr::vss_sessions_for_testing(r);
        assert!(dual.length() == 4, 2);
        let want_dual = vector[2, 2, 3, no_key, 2, 2, 3, no_key];
        assert!(dual.all(|v| pq_vss::recipient_key_epochs(*v) == want_dual), 3);

        let g = Session[ec].dkgs[0];
        range(0, 5).for_each(|_| pq_dkg::touch(g));
        let single = pq_dkg::vss_sessions_for_testing(g);
        assert!(single.all(|v| pq_vss::recipient_key_epochs(*v) == vector[2, 2, 3, no_key]), 4);

        // d holds no fresh key: the ACK helper skips it, so the dealer must reveal d's opening.
        pq_vss::deal_and_ack_for_testing(&ws[0], single[0], &ws);
        assert!(!pq_vss::completed(single[0]), 5);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30012, location = ace::pq_vss)]
    /// A holder whose position pins NO_KEY cannot ACK (it received no ciphertext).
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
    /// Below n - f (old) or n' - f' (new) fresh keys, AWAIT_KEYS keeps waiting after the deadline
    /// and creates no subsession. Here the old committee [a, b, c, d] has 3 fresh keys (enough)
    /// but the new committee [a, b, c, d, e] (n' = 5, f' = 1) has only 3 (needs 4).
    fun test_await_keys_below_threshold_keeps_waiting(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) {
        setup_time(&framework);
        let ws = vector[a, b, c, d, e];
        register(&ws, vector[0, 1, 2, 3, 4], 1);
        let ec = new_session_with_key_epoch(&ace, 4, addrs(&ws, 0, 4), 3, addrs(&ws, 0, 5), 3, 60_000_000, vector[], vector[pq_request()]);
        register(&ws, vector[0, 1, 2], 4);
        timestamp::fast_forward_seconds(3600);
        range(0, 5).for_each(|_| touch(ec));
        assert!(awaiting_keys(ec) && Session[ec].dkgs.is_empty() && Session[ec].dkrs.is_empty(), 0);
        // A stale key does not count, however recent its registration: e registers label 3.
        register(&ws, vector[4], 3);
        touch(ec);
        assert!(awaiting_keys(ec), 1);
        register(&ws, vector[4], 4);
        touch(ec);
        assert!(!awaiting_keys(ec), 2);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3)]
    /// A BLS-only transition (no PQ secret involved) skips AWAIT_KEYS and records no label, even
    /// when no node has a PQ key at all.
    fun test_bls_only_transition_skips_await_keys(framework: signer, ace: signer, a: signer, b: signer, c: signer) {
        setup_time(&framework);
        let ws = vector[a, b, c];
        let nodes = addrs(&ws, 0, 3);
        let ec = new_session_with_key_epoch(&ace, 5, nodes, 2, nodes, 2, 60_000_000, vector[], vector[]);
        assert!(!awaiting_keys(ec) && pq_key_epoch_of(ec) == 0, 0);
        touch(ec); // no DKRs -> START_DKGS
        touch(ec); // no DKGs -> AWAIT
        touch(ec); // -> DONE
        assert!(completed(ec), 1);
        // The legacy constructor behaves the same for BLS-only transitions.
        let legacy = new_session(&ace, nodes, 2, nodes, 2, 60_000_000, vector[], vector[]);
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
}
