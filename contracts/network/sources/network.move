module ace::network {
    use std::error;
    use ace::worker_config;
    use ace::group;
    use ace::pke;
    use aptos_framework::timestamp;
    use ace::dkr;
    use std::option::{Option, Self};
    use ace::dkg;
    use ace::pq_dkg;
    use ace::pq_dkr;
    use ace::pq_share_key;
    use ace::pq_vss;
    use ace::secret_usage;
    use ace::epoch_change;
    use std::bcs;
    use aptos_framework::object::{Self, ExtendRef};
    use aptos_std::bcs_stream;
    use std::vector::range;
    use ace::voting;
    use std::string::{Self, String};
    use aptos_framework::event;

    const MIN_RESHARING_INTERVAL_SECS: u64 = 30;
    const MAX_DESCRIPTION_BYTES: u64 = 1024;

    const E_ONLY_ADMIN_CAN_DO_THIS: u64 = 1;
    const E_INVALID_NODE: u64 = 2;
    const E_EPOCH_CHANGE_ALREADY_IN_PROGRESS: u64 = 3;
    const E_ONLY_ADMIN_OR_CURRENT_NODE_CAN_PROPOSE: u64 = 6;
    const E_UNREACHABLE: u64 = 7;
    const E_PROPOSAL_ALREADY_EXECUTED: u64 = 8;
    const E_ONLY_CURRENT_NODE_CAN_PROPOSE: u64 = 9;
    const E_PROPOSAL_NOT_PENDING: u64 = 10;
    const E_ALREADY_VOTED: u64 = 11;
    const E_UNSUPPORTED_PROPOSAL_SCHEME: u64 = 12;
    const E_PROPOSAL_DESERIALIZATION_FAILED: u64 = 13;
    const E_INVALID_SECRET_SHARING_PARAMETERS: u64 = 14;
    const E_UNSUPPORTED_SECRET_SCHEME: u64 = 15;
    const E_CAN_ONLY_RETAIN_ACTIVE_SECRET: u64 = 16;
    const E_INVALID_RESHARING_INTERVAL: u64 = 17;
    const E_PROPOSAL_IS_NOT_CURRENT: u64 = 18;
    const E_YOU_ALREADY_PROPOSED_IN_THIS_EPOCH: u64 = 19;
    const E_DESCRIPTION_TOO_LONG: u64 = 20;
    /// A proposal involving a post-quantum secret has a committee outside [4, 20].
    const E_PQ_COMMITTEE_SIZE_UNSUPPORTED: u64 = 21;
    /// A proposal involving a post-quantum secret includes a node with no `pq_share_key`.
    const E_PQ_NODE_WITHOUT_SHARE_KEY: u64 = 22;
    /// A proposal involving a post-quantum secret before the admin ran `init_pq_retention_guard`
    /// (needed to keep the active and in-progress epoch keys from being pruned).
    const E_PQ_RETENTION_GUARD_MISSING: u64 = 23;
    /// A threshold passed to `start_initial_epoch` or in `new_proposal` bytes differs from the BLS
    /// threshold derived from the committee size (`bls_threshold`). Thresholds are never chosen:
    /// `start_initial_epoch_v1` and `new_proposal_v1` take none.
    const E_THRESHOLD_NOT_DERIVED: u64 = 24;

    struct ProposalState has store, drop {
        proposal: ProposedEpochConfig,
        voting_session: address,
    }

    struct EpochChangeInfo has store, drop {
        triggering_proposal_idx: Option<u64>,
        session_addr: address,
    }

    /// The PQ epoch changes in effect, each named by its epoch-change id (the address of the
    /// attempt's `epoch_change` session; `@0x0` = none). Each worker registers its per-epoch
    /// X-Wing key in `pq_share_key` for an attempt's epoch-change id; at DONE the successful
    /// attempt becomes `current`, and each worker's key for it is the request-envelope key for
    /// the epoch. A separate resource (created at the service account at the first DONE that
    /// involves PQ keys) keeps `State`'s layout upgrade-compatible.
    struct PqEpochChanges has key {
        /// The attempt that started the current epoch (`@0x0`: none, i.e. epoch 0, or the epoch
        /// was entered without a PQ secret).
        current: address,
        /// `current` of the previous epoch (buffer window).
        previous: address,
    }

    /// Capability to set `pq_share_key`'s protected epoch changes (the keys that registration
    /// never prunes). `pq_share_key` is in a package this one depends on, so it cannot read which
    /// epoch changes are current, previous or running; `network` pushes them through this
    /// guard. Stored at @ace (minting it needs @ace's signer) by `start_initial_epoch_v1` or, for
    /// a network started before PQ support, by the admin's one-time `init_pq_retention_guard`.
    struct PqRetentionGuard has key {
        guard: pq_share_key::RetentionGuard,
    }

    #[event]
    /// An epoch-change attempt FAILED: the network stays in epoch `epoch` with its committee and
    /// secrets, does not record the attempt as current, and may start a new attempt (a new
    /// session). `triggering_proposal_idx` is the dropped proposal slot, if any.
    struct EpochChangeAbandoned has drop, store {
        epoch: u64,
        session_addr: address,
        triggering_proposal_idx: Option<u64>,
    }

    struct State has key {
        epoch: u64,
        epoch_start_time_micros: u64,
        epoch_duration_micros: u64,
        cur_nodes: vector<address>,
        /// Threshold of the current BLS secrets: `bls_threshold` of the committee size, set at
        /// `start_initial_epoch_v1` and at every epoch change.
        cur_threshold: u64,
        secrets: vector<address>,
        /// Stores proposals from nodes and admin, therefore having length n+1. indices 0..<n are for nodes, n is for admin.
        proposals: vector<Option<ProposalState>>,
        epoch_change_info: Option<EpochChangeInfo>,
    }

    struct SignerStore has key {
        extend_ref: ExtendRef,
    }

    struct ProposedEpochConfig has store, drop, copy {
        nodes: vector<address>,
        /// `bls_threshold(nodes.length())`, the BLS threshold the epoch change uses.
        threshold: u64,
        epoch_duration_micros: u64,
        /// can only be a subset of the currently active secret set.
        secrets_to_retain: vector<address>,
        /// Each results in a DKG in epoch change.
        new_secrets: vector<secret_usage::SecretRequest>,
        /// limit: 1024 bytes
        description: String,
        /// Must match state.epoch at submission time; prevents stale proposals from firing.
        target_epoch: u64,
    }

    struct SecretInfo has drop {
        current_session: address,
        keypair_id: address,
        scheme: u8,
        expected_usage: u64,
        note: String,
    }

    #[view]
    public fun state_bcs(): vector<u8> {
        bcs::to_bytes(&State[@ace])
    }

    struct ProposalView has drop {
        proposal: ProposedEpochConfig,
        voting_session: address,
        /// votes[i] == true iff cur_nodes[i] has voted for this proposal.
        votes: vector<bool>,
        /// true iff enough votes have been cast to pass (i.e. touch would mark it PASSED).
        voting_passed: bool,
    }

    struct EpochChangeView has drop {
        triggering_proposal_idx: Option<u64>,
        session_addr: address,
        nxt_nodes: vector<address>,
        nxt_threshold: u64,
    }

    struct StateViewV0 has drop {
        epoch: u64,
        epoch_start_time_micros: u64,
        epoch_duration_micros: u64,
        cur_nodes: vector<address>,
        cur_threshold: u64,
        secrets: vector<SecretInfo>,
        /// Length == cur_nodes.length() + 1; index i is node i's proposal, last index is admin's.
        proposals: vector<Option<ProposalView>>,
        epoch_change_info: Option<EpochChangeView>,
    }

    /// `StateViewV0` plus what PQ nodes and clients need to decide locally: the PQ epoch changes
    /// in effect and the status of the running epoch change. A struct of its own, so that
    /// `StateViewV0` (decoded strictly by v5 workers, and embedded in `DiscoveryViewV0`) keeps
    /// its layout.
    struct StateViewV1 has drop {
        /// Byte-identical to `state_view_v0_bcs()` at the same ledger version.
        v0: StateViewV0,
        /// The epoch change that set up the current epoch: each worker's key registered for it
        /// in `pq_share_key` is its request-envelope key for the epoch. `@0x0`: none (epoch 0,
        /// or the epoch was entered without a PQ secret).
        pq_current_epoch_change: address,
        /// `pq_current_epoch_change` of the previous epoch (buffer window). `@0x0`: none.
        pq_previous_epoch_change: address,
        /// Whether the running epoch change (`v0.epoch_change_info`) needs PQ keys
        /// (`epoch_change::requires_pq_keys`). False when none runs.
        epoch_change_requires_pq_keys: bool,
        /// Whether the running epoch change has FAILED (final; the next `touch` rolls the
        /// network back and clears `epoch_change_info`). False when none runs.
        epoch_change_failed: bool,
    }

    // Single BCS-encoded snapshot covering network::State plus all sub-protocol data nodes
    // need to make local decisions (touch, epoch-change-nxt membership, proposal vote status).
    #[view]
    public fun state_view_v0_bcs(): vector<u8> {
        bcs::to_bytes(&build_state_view_v0())
    }

    // `state_view_v0_bcs` plus the PQ epoch changes (see `StateViewV1`): what PQ nodes read each
    // tick, and what PQ clients read for the current epoch change.
    #[view]
    public fun state_view_v1_bcs(): vector<u8> {
        bcs::to_bytes(&build_state_view_v1())
    }

    fun build_state_view_v1(): StateViewV1 {
        let v0 = build_state_view_v0();
        let (current, previous) = current_and_previous_pq_epoch_changes();
        let (requires_pq_keys, failed) = if (v0.epoch_change_info.is_some()) {
            let session = v0.epoch_change_info.borrow().session_addr;
            (epoch_change::requires_pq_keys(session), epoch_change::failed(session))
        } else {
            (false, false)
        };
        StateViewV1 {
            v0,
            pq_current_epoch_change: current,
            pq_previous_epoch_change: previous,
            epoch_change_requires_pq_keys: requires_pq_keys,
            epoch_change_failed: failed,
        }
    }

    fun build_state_view_v0(): StateViewV0 {
        let state = &State[@ace];

        let proposals = vector[];
        let i = 0;
        while (i < state.proposals.length()) {
            let p = &state.proposals[i];
            if (p.is_none()) {
                proposals.push_back(option::none());
            } else {
                let ps = p.borrow();
                let (votes, threshold) = voting::session_votes_and_threshold(ps.voting_session);
                let num_votes = 0u64;
                let j = 0;
                while (j < votes.length()) {
                    if (votes[j]) { num_votes += 1; };
                    j += 1;
                };
                proposals.push_back(option::some(ProposalView {
                    proposal: ps.proposal,
                    voting_session: ps.voting_session,
                    votes,
                    voting_passed: num_votes >= threshold,
                }));
            };
            i += 1;
        };

        let epoch_change_info = if (state.epoch_change_info.is_some()) {
            let info = state.epoch_change_info.borrow();
            let (nxt_nodes, nxt_threshold) = epoch_change::nxt_nodes_and_threshold(info.session_addr);
            option::some(EpochChangeView {
                triggering_proposal_idx: info.triggering_proposal_idx,
                session_addr: info.session_addr,
                nxt_nodes,
                nxt_threshold,
            })
        } else {
            option::none()
        };

        let secrets = {
            let n = state.secrets.length();
            let i = 0;
            let result = vector[];
            while (i < n) {
                let addr = state.secrets[i];
                let (keypair_id, scheme, expected_usage, note) = secret_keypair_id_scheme_usage_and_note(addr);
                result.push_back(SecretInfo { current_session: addr, keypair_id, scheme, expected_usage, note });
                i += 1;
            };
            result
        };

        StateViewV0 {
            epoch: state.epoch,
            epoch_start_time_micros: state.epoch_start_time_micros,
            epoch_duration_micros: state.epoch_duration_micros,
            cur_nodes: state.cur_nodes,
            cur_threshold: state.cur_threshold,
            secrets,
            proposals,
            epoch_change_info,
        }
    }

    struct NodeDiscoveryV0 has drop {
        addr: address,
        /// worker_config::get_endpoint(addr); none if the node has not registered one yet.
        endpoint: Option<String>,
        enc_key: pke::EncryptionKey,
    }

    /// A secret's session, reduced to exactly what an off-chain client reads: the base point, the
    /// master public key (result_pk), and the per-holder share PKs. Uniform across DKG and DKR
    /// sessions, so no dkg/dkr discriminator is needed.
    struct SessionDiscoveryV0 has drop {
        addr: address,
        base_point: group::Element,
        result_pk: group::Element,
        share_pks: vector<group::Element>,
    }

    /// Everything an off-chain client needs to encrypt / decrypt / VRF-derive without any
    /// follow-up node-API calls, bundled into one typed #[view].
    struct DiscoveryViewV0 has drop {
        state_view: StateViewV0,
        /// One per State.cur_nodes, in cur_nodes order.
        nodes: vector<NodeDiscoveryV0>,
        /// Dedup union over secrets of {current_session, keypair_id}. keypair_id is always a DKG
        /// session (the origin); current_session is dkg for initial secrets, dkr after resharing.
        sessions: vector<SessionDiscoveryV0>,
    }

    // Single #[view] that collapses the per-decryption 2N+1 node-API calls into one, so a keyless
    // discovery service can serve the whole snapshot. See DiscoveryViewV0.
    #[view]
    public fun discovery_view_v0_bcs(): vector<u8> {
        let state = &State[@ace];

        let nodes = vector[];
        state.cur_nodes.for_each_ref(|node_ref| {
            let node = *node_ref;
            let endpoint = if (worker_config::has_endpoint(node)) {
                option::some(worker_config::get_endpoint(node))
            } else {
                option::none()
            };
            nodes.push_back(NodeDiscoveryV0 {
                addr: node,
                endpoint,
                enc_key: worker_config::get_pke_enc_key(node),
            });
        });

        // Collect the dedup union of {current_session, keypair_id} over all secrets.
        let session_addrs = vector[];
        state.secrets.for_each_ref(|secret_ref| {
            let current_session = *secret_ref;
            // PQ secrets have no base point / public key / share PKs, so they get no
            // SessionDiscoveryV0 entry; their SecretInfo (scheme = group scheme none) is in
            // state_view.
            if (!epoch_change::is_pq_secret(current_session)) {
                let (keypair_id, _, _, _) = secret_keypair_id_scheme_usage_and_note(current_session);
                if (!session_addrs.contains(&current_session)) {
                    session_addrs.push_back(current_session);
                };
                if (!session_addrs.contains(&keypair_id)) {
                    session_addrs.push_back(keypair_id);
                };
            };
        });

        let sessions = vector[];
        session_addrs.for_each(|addr| {
            let (base_point, result_pk, share_pks) = if (dkg::is_session(addr)) {
                dkg::base_result_shares(addr)
            } else {
                dkr::base_result_shares(addr)
            };
            sessions.push_back(SessionDiscoveryV0 { addr, base_point, result_pk, share_pks });
        });

        bcs::to_bytes(&DiscoveryViewV0 {
            state_view: build_state_view_v0(),
            nodes,
            sessions,
        })
    }

    /// (keypair_id, scheme, expected_usage, note) of a current secret session, dispatched over
    /// dkg / dkr / pq_dkg / pq_dkr.
    fun secret_keypair_id_scheme_usage_and_note(addr: address): (address, u8, u64, String) {
        if (dkg::is_session(addr)) {
            dkg::keypair_id_scheme_usage_and_note(addr)
        } else if (pq_dkg::is_session(addr)) {
            pq_dkg::keypair_id_scheme_usage_and_note(addr)
        } else if (pq_dkr::is_session(addr)) {
            pq_dkr::keypair_id_scheme_usage_and_note(addr)
        } else {
            dkr::keypair_id_scheme_usage_and_note(addr)
        }
    }

    /// f = floor((n-1)/3): the faulty nodes a committee of n tolerates.
    fun fault_bound(n: u64): u64 {
        if (n == 0) 0 else (n - 1) / 3
    }

    /// Votes a proposal needs: n - f of the current committee of n.
    fun proposal_quorum(n: u64): u64 {
        n - fault_bound(n)
    }

    /// Threshold of the BLS secrets held by a committee of n: floor(n/2) + 1, the smallest t
    /// with t >= 2, 2t > n and t <= n (valid iff n >= 2). Post-quantum secrets derive their own
    /// (`pq_vss::derived_threshold`).
    fun bls_threshold(n: u64): u64 {
        n / 2 + 1
    }

    /// Aborts unless a passed `threshold` is the derived `bls_threshold(n)`.
    fun assert_threshold_derived(n: u64, threshold: u64) {
        assert!(threshold == bls_threshold(n), error::invalid_argument(E_THRESHOLD_NOT_DERIVED));
    }

    /// Aborts unless a committee of n can hold BLS secrets: `bls_threshold(n)` meets
    /// t >= 2, 2t > n, t <= n, i.e. n >= 2.
    fun assert_bls_committee_size(n: u64) {
        let t = bls_threshold(n);
        assert!(t >= 2 && 2*t > n && t <= n, error::invalid_argument(E_INVALID_SECRET_SHARING_PARAMETERS));
    }

    /// `start_initial_epoch_v1` for callers that pass a threshold: aborts with
    /// `E_THRESHOLD_NOT_DERIVED` unless `threshold == bls_threshold(nodes.length())`.
    entry fun start_initial_epoch(ace: &signer, nodes: vector<address>, threshold: u64, resharing_interval_secs: u64) {
        assert_threshold_derived(nodes.length(), threshold);
        start_initial_epoch_v1(ace, nodes, resharing_interval_secs);
    }

    /// Admin: start epoch 0 with committee `nodes` and BLS threshold `bls_threshold(n)`.
    entry fun start_initial_epoch_v1(ace: &signer, nodes: vector<address>, resharing_interval_secs: u64) {
        assert!(@ace == ace.address_of(), error::invalid_argument(E_ONLY_ADMIN_CAN_DO_THIS));
        let n = nodes.length();
        assert_bls_committee_size(n);
        assert!(resharing_interval_secs >= MIN_RESHARING_INTERVAL_SECS, error::invalid_argument(E_INVALID_RESHARING_INTERVAL));
        nodes.for_each(|node| {
            assert!(worker_config::has_pke_enc_key(node), error::invalid_argument(E_INVALID_NODE));
        });

        let object_ref = object::create_sticky_object(@ace);
        let extend_ref = object_ref.generate_extend_ref();
        move_to(ace, SignerStore {
            extend_ref,
        });
        init_pq_retention_guard(ace);

        let epoch_start_time_micros = timestamp::now_microseconds();
        move_to(ace, State {
            epoch: 0,
            epoch_start_time_micros,
            epoch_duration_micros: resharing_interval_secs * 1_000_000,
            cur_nodes: nodes,
            cur_threshold: bls_threshold(n),
            secrets: vector[],
            proposals: range(0, n+1).map(|_| option::none()),
            epoch_change_info: option::none(),
        });
    }

    /// Admin, idempotent: store the `pq_share_key` retention guard at @ace.
    /// `start_initial_epoch_v1` does this; a network started before PQ support needs it once
    /// before its first PQ proposal.
    entry fun init_pq_retention_guard(ace: &signer) {
        assert!(@ace == ace.address_of(), error::invalid_argument(E_ONLY_ADMIN_CAN_DO_THIS));
        if (!exists<PqRetentionGuard>(@ace)) {
            move_to(ace, PqRetentionGuard { guard: pq_share_key::new_retention_guard(ace) });
        };
    }

    /// Keep the epoch keys of the current, previous and pending epoch changes from being pruned
    /// (`pq_share_key` retention): the active request-envelope key, the buffer-window key and
    /// the running attempt's key. Keys of failed attempts lose protection. Called when an attempt
    /// starts, at DONE and at FAILED. No-op without the guard (then no PQ secret exists).
    fun sync_protected_epoch_changes(pending: address) {
        if (!exists<PqRetentionGuard>(@ace)) return;
        let (current, previous) = current_and_previous_pq_epoch_changes();
        pq_share_key::set_protected_epoch_changes(&PqRetentionGuard[@ace].guard, vector[current, previous, pending]);
    }

    fun original_dkg_session(secret_addr: address): address {
        if (dkg::completed(secret_addr)) {
            secret_addr
        } else {
            let (original_dkg_session, _, _, _, _, _) = dkr::params_for_resharing(secret_addr);
            original_dkg_session
        }
    }

    fun service_account_addr(): address {
        object::address_from_extend_ref(&SignerStore[@ace].extend_ref)
    }

    /// At DONE: `session` becomes the current PQ epoch change if it involved PQ keys (else the
    /// current one becomes `@0x0`), and the old current one becomes `previous`.
    fun record_pq_epoch_change(session: address) {
        let service_account = SignerStore[@ace].extend_ref.generate_signer_for_extending();
        let addr = service_account.address_of();
        let current = if (epoch_change::requires_pq_keys(session)) session else @0x0;
        if (!exists<PqEpochChanges>(addr)) {
            if (current == @0x0) return; // (none, none) stays (none, none)
            move_to(&service_account, PqEpochChanges { current: @0x0, previous: @0x0 });
        };
        let ecs = &mut PqEpochChanges[addr];
        ecs.previous = ecs.current;
        ecs.current = current;
    }

    fun current_and_previous_pq_epoch_changes(): (address, address) {
        let addr = service_account_addr();
        if (!exists<PqEpochChanges>(addr)) return (@0x0, @0x0);
        let ecs = &PqEpochChanges[addr];
        (ecs.current, ecs.previous)
    }

    /// `session` if it needs PQ keys (the running attempt whose keys are protected), else `@0x0`.
    fun pq_pending_of(session: address): address {
        if (epoch_change::requires_pq_keys(session)) session else @0x0
    }

    #[randomness]
    /// Node should call this only after the current epoch is older than the epoch duration.
    ///
    /// With an epoch change running: at DONE, switch to the new epoch; at FAILED (including the
    /// epoch change's overall deadline, applied here), roll back: stay in the current epoch with
    /// its committee, threshold and secrets, do not record the attempt as current, drop the
    /// triggering proposal (its proposer may propose again), and clear the epoch change so a new
    /// attempt can start (a new proposal, or the scheduled resharing on a later `touch`).
    entry fun touch() {
        let state = &mut State[@ace];
        let now_micros = timestamp::now_microseconds();
        if (state.epoch_change_info.is_some()) {
            let session = state.epoch_change_info.borrow().session_addr;
            if (epoch_change::completed(session)) {
                let (nodes, threshold, secrets, epoch_duration_micros) = epoch_change::results(session);
                record_pq_epoch_change(session);
                state.epoch += 1;
                state.epoch_start_time_micros = now_micros;
                state.cur_nodes = nodes;
                state.cur_threshold = threshold;
                state.secrets = secrets;
                state.epoch_duration_micros = epoch_duration_micros;
                state.proposals = range(0, nodes.length()+1).map(|_| option::none());
                state.epoch_change_info = option::none();
                sync_protected_epoch_changes(@0x0);
            } else if (epoch_change::check_failed(session)) {
                let EpochChangeInfo { triggering_proposal_idx, session_addr } = state.epoch_change_info.extract();
                if (triggering_proposal_idx.is_some()) {
                    state.proposals[*triggering_proposal_idx.borrow()] = option::none();
                };
                event::emit(EpochChangeAbandoned {
                    epoch: state.epoch,
                    session_addr,
                    triggering_proposal_idx,
                });
                sync_protected_epoch_changes(@0x0);
            }
        } else {
            // Touch all voting sessions.
            state.proposals.for_each_ref(|proposal: &Option<ProposalState>|{
                if (proposal.is_some()) {
                    let session = proposal.borrow().voting_session;
                    voting::touch(session);
                }
            });

            // Try find an approved proposal.
            let approved_proposal_found = false;
            let approved_proposal_idx = 0;
            let i = 0;
            while (i < state.proposals.length()) {
                let proposal = &state.proposals[i];
                if (proposal.is_some() && voting::completed(proposal.borrow().voting_session)) {
                    approved_proposal_found = true;
                    approved_proposal_idx = i;
                    break;
                };
                i += 1;
            };
            if (approved_proposal_found) {
                let p = state.proposals[approved_proposal_idx].borrow().proposal;
                start_epoch_change(
                    state, option::some(approved_proposal_idx),
                    p.nodes, p.epoch_duration_micros, p.secrets_to_retain, p.new_secrets,
                );
            } else if (now_micros - state.epoch_start_time_micros >= state.epoch_duration_micros) {
                // Scheduled resharing: same committee, every current secret, no new one.
                let (nodes, duration, secrets) = (state.cur_nodes, state.epoch_duration_micros, state.secrets);
                start_epoch_change(state, option::none(), nodes, duration, secrets, vector[]);
            }
        }
    }

    /// Starts an epoch-change attempt from the current committee to `nxt_nodes` and records it
    /// as running. Its BLS threshold is `bls_threshold(nxt_nodes.length())`, whatever the
    /// current one; a BLS DKR reshares from the old threshold to it.
    fun start_epoch_change(
        state: &mut State,
        triggering_proposal_idx: Option<u64>,
        nxt_nodes: vector<address>,
        nxt_epoch_duration_micros: u64,
        secrets_to_reshare: vector<address>,
        new_secrets: vector<secret_usage::SecretRequest>,
    ) {
        let nxt_threshold = bls_threshold(nxt_nodes.length());
        let service_account = SignerStore[@ace].extend_ref.generate_signer_for_extending();
        let session = epoch_change::new_attempt(
            &service_account, state.cur_nodes, state.cur_threshold,
            nxt_nodes, nxt_threshold, nxt_epoch_duration_micros, secrets_to_reshare, new_secrets,
        );
        state.epoch_change_info = option::some(EpochChangeInfo { triggering_proposal_idx, session_addr: session });
        sync_protected_epoch_changes(pq_pending_of(session));
    }

    #[randomness]
    /// Submit a proposal in the v0 byte format (`ProposedEpochConfig` BCS, with `threshold`).
    /// Aborts with `E_THRESHOLD_NOT_DERIVED` unless `threshold == bls_threshold(nodes.length())`.
    /// `new_proposal_v1` takes the same bytes without `threshold`.
    entry fun new_proposal(proposer: &signer, proposal_bcs: vector<u8>) {
        submit_proposal(proposer, proposal_bcs, true);
    }

    #[randomness]
    /// Submit a proposal in the v1 byte format: `ProposedEpochConfig` BCS without `threshold`
    /// (see `proposal_from_bcs`). Admin or a current node; a node's proposal counts as its vote.
    /// It passes with `proposal_quorum(n)` votes of the current committee of n.
    entry fun new_proposal_v1(proposer: &signer, proposal_bcs: vector<u8>) {
        submit_proposal(proposer, proposal_bcs, false);
    }

    fun submit_proposal(proposer: &signer, proposal_bcs: vector<u8>, has_threshold: bool) {
        let state = &mut State[@ace];
        let proposer_addr = proposer.address_of();
        let (proposed_by_node, node_idx) = state.cur_nodes.find(|node| *node == proposer_addr);
        assert!(@ace == proposer_addr || proposed_by_node, error::permission_denied(E_ONLY_ADMIN_OR_CURRENT_NODE_CAN_PROPOSE));
        assert!(state.epoch_change_info.is_none(), error::invalid_state(E_EPOCH_CHANGE_ALREADY_IN_PROGRESS));
        let proposal = proposal_from_bcs(proposal_bcs, has_threshold);
        validate_proposal(state, &proposal);

        let signer_store = &SignerStore[@ace];
        let service_account = signer_store.extend_ref.generate_signer_for_extending();
        let quorum = proposal_quorum(state.cur_nodes.length());
        let voting_session = voting::new_session(&service_account, state.cur_nodes, quorum);
        let proposal_state = ProposalState {
            proposal,
            voting_session,
        };
        let proposer_idx = if (@ace == proposer_addr) { state.cur_nodes.length() } else { node_idx };
        assert!(state.proposals[proposer_idx].is_none(), error::invalid_state(E_YOU_ALREADY_PROPOSED_IN_THIS_EPOCH));
        state.proposals[proposer_idx] = option::some(proposal_state);

        // Self-approve.
        if (proposed_by_node) {
            voting::vote(proposer, voting_session);
        }
    }

    /// Parses proposal bytes: the BCS of `ProposedEpochConfig`'s fields in order, where the v1
    /// format (`has_threshold == false`) omits `threshold` and the parsed proposal gets
    /// `bls_threshold(nodes.length())`. Trailing bytes abort.
    fun proposal_from_bcs(proposal_bcs: vector<u8>, has_threshold: bool): ProposedEpochConfig {
        let stream = bcs_stream::new(proposal_bcs);
        let nodes = bcs_stream::deserialize_vector(&mut stream, |stream| bcs_stream::deserialize_address(stream));
        let threshold = if (has_threshold) bcs_stream::deserialize_u64(&mut stream) else bls_threshold(nodes.length());
        let proposal = ProposedEpochConfig {
            nodes,
            threshold,
            epoch_duration_micros: bcs_stream::deserialize_u64(&mut stream),
            secrets_to_retain: bcs_stream::deserialize_vector(&mut stream, |stream| bcs_stream::deserialize_address(stream)),
            new_secrets: bcs_stream::deserialize_vector(&mut stream, |stream| {
                secret_usage::new_request(
                    bcs_stream::deserialize_u64(stream),
                    bcs_stream::deserialize_string(stream),
                )
            }),
            description: bcs_stream::deserialize_string(&mut stream),
            target_epoch: bcs_stream::deserialize_u64(&mut stream),
        };
        assert!(!bcs_stream::has_remaining(&mut stream), error::invalid_argument(E_PROPOSAL_DESERIALIZATION_FAILED));
        proposal
    }

    fun validate_proposal(state: &State, proposal: &ProposedEpochConfig) {
        // Validate target epoch — reject stale proposals.
        assert!(proposal.target_epoch == state.epoch, error::invalid_argument(E_PROPOSAL_IS_NOT_CURRENT));
        assert!(string::length(&proposal.description) <= MAX_DESCRIPTION_BYTES, error::invalid_argument(E_DESCRIPTION_TOO_LONG));

        // Validate nodes and threshold: the BLS threshold is derived from n (v0 bytes must carry
        // exactly that value), which needs n >= 2.
        let n = proposal.nodes.length();
        assert_threshold_derived(n, proposal.threshold);
        assert_bls_committee_size(n);

        // Post-quantum secrets: the PQ threshold is derived from n (pq_dkg / pq_dkr ignore
        // `proposal.threshold`), the committee must be in [4, 20], and every node needs a
        // registered `pq_share_key` (any key, e.g. its bootstrap key under `@0x0`), showing it
        // runs a PQ-capable worker.
        let involves_pq = proposal.secrets_to_retain.any(|secret| epoch_change::is_pq_secret(*secret))
            || proposal.new_secrets.any(|request| secret_usage::request_is_pq(request));
        if (involves_pq) {
            assert!(pq_vss::committee_size_supported(n), error::invalid_argument(E_PQ_COMMITTEE_SIZE_UNSUPPORTED));
            assert!(exists<PqRetentionGuard>(@ace), error::invalid_state(E_PQ_RETENTION_GUARD_MISSING));
        };

        proposal.nodes.for_each_ref(|node| {
            assert!(worker_config::has_pke_enc_key(*node), error::invalid_argument(E_INVALID_NODE));
            if (involves_pq) {
                assert!(pq_share_key::has_key(*node), error::invalid_argument(E_PQ_NODE_WITHOUT_SHARE_KEY));
            };
        });

        // Validate epoch duration.
        assert!(proposal.epoch_duration_micros >= MIN_RESHARING_INTERVAL_SECS * 1_000_000, error::invalid_argument(E_INVALID_RESHARING_INTERVAL));

        // Validate new secrets.
        proposal.new_secrets.for_each_ref(|request| {
            secret_usage::validate_request(request);
        });

        // Validate secrets.
        proposal.secrets_to_retain.for_each_ref(|secret_addr| {
            assert!(state.secrets.contains(secret_addr), error::invalid_argument(E_CAN_ONLY_RETAIN_ACTIVE_SECRET));
        });
    }

    #[test_only]
    /// (proposal_quorum(n), bls_threshold(n)) for tests in `tests/`.
    public fun derived_for_testing(n: u64): (u64, u64) {
        (proposal_quorum(n), bls_threshold(n))
    }

    #[test_only]
    public fun start_initial_epoch_for_testing(ace: &signer, nodes: vector<address>, threshold: u64, secs: u64) {
        start_initial_epoch(ace, nodes, threshold, secs);
    }

    #[test_only]
    public fun start_initial_epoch_v1_for_testing(ace: &signer, nodes: vector<address>, secs: u64) {
        start_initial_epoch_v1(ace, nodes, secs);
    }

    #[test_only]
    public fun new_proposal_for_testing(proposer: &signer, proposal_bcs: vector<u8>) {
        new_proposal(proposer, proposal_bcs);
    }

    #[test_only]
    public fun new_proposal_v1_for_testing(proposer: &signer, proposal_bcs: vector<u8>) {
        new_proposal_v1(proposer, proposal_bcs);
    }

    #[test_only]
    #[lint::allow_unsafe_randomness]
    public fun touch_for_testing() {
        touch();
    }

    #[test_only]
    /// (epoch, cur_nodes, cur_threshold, running epoch change or `@0x0`).
    public fun state_for_testing(): (u64, vector<address>, u64, address) acquires State {
        let s = &State[@ace];
        let running = if (s.epoch_change_info.is_some()) s.epoch_change_info.borrow().session_addr else @0x0;
        (s.epoch, s.cur_nodes, s.cur_threshold, running)
    }

    #[test_only]
    /// (voting session, `threshold` field) of the proposal in `slot`.
    public fun proposal_for_testing(slot: u64): (address, u64) acquires State {
        let ps = State[@ace].proposals[slot].borrow();
        (ps.voting_session, ps.proposal.threshold)
    }

    #[test_only]
    /// Stands for a network whose BLS threshold is not the derived one.
    public fun set_cur_threshold_for_testing(threshold: u64) acquires State {
        State[@ace].cur_threshold = threshold;
    }

    #[test_only]
    fun test_state(nodes: vector<address>, secrets: vector<address>): State {
        let n = nodes.length();
        State {
            epoch: 0,
            epoch_start_time_micros: 0,
            epoch_duration_micros: 60_000_000,
            cur_threshold: bls_threshold(n),
            cur_nodes: nodes,
            secrets,
            proposals: range(0, n + 1).map(|_| option::none()),
            epoch_change_info: option::none(),
        }
    }

    #[test_only]
    fun test_proposal(nodes: vector<address>, retain: vector<address>, new_secrets: vector<secret_usage::SecretRequest>): ProposedEpochConfig {
        let n = nodes.length();
        ProposedEpochConfig {
            nodes,
            threshold: bls_threshold(n),
            epoch_duration_micros: 60_000_000,
            secrets_to_retain: retain,
            new_secrets,
            description: string::utf8(b""),
            target_epoch: 0,
        }
    }

    #[test_only]
    fun check_proposal(state: State, proposal: ProposedEpochConfig) {
        validate_proposal(&state, &proposal);
        let State {
            epoch: _, epoch_start_time_micros: _, epoch_duration_micros: _, cur_nodes: _,
            cur_threshold: _, secrets: _, proposals: _, epoch_change_info: _,
        } = state;
    }

    #[test_only]
    fun many_addrs(n: u64): vector<address> {
        range(0, n).map(|i| aptos_std::from_bcs::to_address(bcs::to_bytes(&((i as u256) + 0x1000))))
    }

    #[test_only]
    fun pq_request(): secret_usage::SecretRequest {
        secret_usage::new_request(secret_usage::usage_pilvi_dprf_13824_q318(), string::utf8(b"pq"))
    }

    #[test_only]
    /// Registers the worker's v1 PKE key and, if `pq`, a bootstrap share key (under `@0x0`).
    fun register_worker(w: &signer, pq: bool) {
        let ek = vector[1u8, 32u8];
        range(0, 32).for_each(|_| ek.push_back(7));
        worker_config::register_pke_enc_key(w, ek);
        if (pq) pq_share_key::register(w, @0x0, pq_share_key::test_xwing_ek_bytes(1));
    }

    #[test]
    #[expected_failure(abort_code = 0x10015, location = Self)]
    /// A new PQ secret on a 21-node committee is rejected.
    fun test_pq_new_secret_rejects_21_nodes() {
        let nodes = many_addrs(21);
        check_proposal(test_state(nodes, vector[]), test_proposal(nodes, vector[], vector[pq_request()]));
    }

    #[test(framework = @0x1)]
    #[expected_failure(abort_code = 0x10015, location = Self)]
    /// Retaining an existing PQ secret while growing the committee to 21 is rejected.
    fun test_pq_retained_secret_rejects_21_nodes(framework: signer) {
        let four = many_addrs(4);
        let pq = pq_dkg::new_session(&framework, four, secret_usage::usage_pilvi_dprf_13824_q318(), string::utf8(b""), pq_vss::empty_key_set(@0xec1));
        check_proposal(test_state(four, vector[pq]), test_proposal(many_addrs(21), vector[pq], vector[]));
    }

    #[test]
    #[expected_failure(abort_code = 0x10002, location = Self)]
    /// Without PQ secrets the 20-node limit does not apply: 21 nodes pass the PQ check and fail
    /// later only because these test nodes have no PKE key.
    fun test_bls_only_has_no_20_node_limit() {
        let nodes = many_addrs(21);
        check_proposal(test_state(nodes, vector[]), test_proposal(nodes, vector[], vector[]));
    }

    #[test(ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// Bootstrap share keys are enough for a PQ proposal.
    fun test_pq_proposal_accepted(ace: signer, a: signer, b: signer, c: signer, d: signer) {
        init_pq_retention_guard(&ace);
        let ws = vector[a, b, c, d];
        ws.for_each_ref(|w| register_worker(w, true));
        let nodes = ws.map_ref(|w| w.address_of());
        check_proposal(test_state(nodes, vector[]), test_proposal(nodes, vector[], vector[pq_request()]));
    }

    #[test(ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10016, location = Self)]
    fun test_pq_proposal_requires_share_keys(ace: signer, a: signer, b: signer, c: signer, d: signer) {
        init_pq_retention_guard(&ace);
        let ws = vector[a, b, c, d];
        ws.for_each_ref(|w| register_worker(w, false));
        let nodes = ws.map_ref(|w| w.address_of());
        check_proposal(test_state(nodes, vector[]), test_proposal(nodes, vector[], vector[pq_request()]));
    }

    #[test(a = @0xa1, b = @0xa2, c = @0xa3)]
    #[expected_failure(abort_code = 0x10015, location = Self)]
    fun test_pq_proposal_rejects_3_nodes(a: signer, b: signer, c: signer) {
        let ws = vector[a, b, c];
        ws.for_each_ref(|w| register_worker(w, true));
        let nodes = ws.map_ref(|w| w.address_of());
        check_proposal(test_state(nodes, vector[]), test_proposal(nodes, vector[], vector[pq_request()]));
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// State and discovery views dispatch over PQ sessions: SecretInfo carries the pseudo
    /// scheme, and PQ secrets get no SessionDiscoveryV0 entry.
    fun test_views_cover_pq_secrets(framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer) acquires State {
        aptos_framework::timestamp::set_time_has_started_for_testing(&framework);
        let ws = vector[a, b, c, d];
        ws.for_each_ref(|w| register_worker(w, true));
        let nodes = ws.map_ref(|w| w.address_of());
        let pq = pq_dkg::new_session(&framework, nodes, secret_usage::usage_pilvi_dprf_13824_q318(), string::utf8(b"pq"), pq_vss::empty_key_set(@0xec1));
        move_to(&ace, test_state(nodes, vector[pq]));
        let view = build_state_view_v0();
        assert!(view.secrets.length() == 1, 0);
        let info = &view.secrets[0];
        assert!(info.current_session == pq && info.keypair_id == pq, 1);
        assert!(info.scheme == secret_usage::group_scheme_none(), 2);
        assert!(info.expected_usage == secret_usage::usage_pilvi_dprf_13824_q318(), 3);
        // Must not abort on the PQ secret.
        discovery_view_v0_bcs();
    }

    #[test_only]
    /// Asserts the PQ fields of `state_view_v1_bcs`: (current, previous) PQ epoch changes and,
    /// for the running epoch change (`@0x0`: none runs), whether it needs PQ keys and whether
    /// it FAILED.
    fun assert_pq_view(
        current: address, previous: address, running: address, requires_pq_keys: bool, failed: bool, code: u64,
    ) acquires State, SignerStore, PqEpochChanges {
        let v = build_state_view_v1();
        let r = if (v.v0.epoch_change_info.is_some()) v.v0.epoch_change_info.borrow().session_addr else @0x0;
        assert!(v.pq_current_epoch_change == current && v.pq_previous_epoch_change == previous && r == running, code);
        assert!(v.epoch_change_requires_pq_keys == requires_pq_keys && v.epoch_change_failed == failed, code);
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// `state_view_v1_bcs`: the running PQ attempt needs PQ keys; at DONE it becomes current and
    /// the old current one previous. A BLS-only epoch change needs no PQ keys and makes current
    /// none. The v1 bytes start with the v0 bytes, followed by the four PQ fields.
    fun test_state_view_v1_per_attempt(framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer)
    acquires State, SignerStore, PqEpochChanges {
        timestamp::set_time_has_started_for_testing(&framework);
        let ws = vector[a, b, c, d];
        ws.for_each_ref(|w| register_worker(w, true));
        let nodes = ws.map_ref(|w| w.address_of());
        let object_ref = object::create_sticky_object(@ace);
        move_to(&ace, SignerStore { extend_ref: object_ref.generate_extend_ref() });
        move_to(&ace, test_state(nodes, vector[]));
        assert_pq_view(@0x0, @0x0, @0x0, false, false, 0);

        let service = SignerStore[@ace].extend_ref.generate_signer_for_extending();
        let ec1 = epoch_change::new_attempt(&service, nodes, 3, nodes, 3, 60_000_000, vector[], vector[pq_request()]);
        State[@ace].epoch_change_info = option::some(EpochChangeInfo { triggering_proposal_idx: option::none(), session_addr: ec1 });
        assert_pq_view(@0x0, @0x0, ec1, true, false, 1);
        let (v0, v1) = (state_view_v0_bcs(), state_view_v1_bcs());
        assert!(v1.length() == v0.length() + 66 && v1.slice(0, v0.length()) == v0, 7);
        record_pq_epoch_change(ec1);
        State[@ace].epoch_change_info = option::none();
        assert_pq_view(ec1, @0x0, @0x0, false, false, 2);

        let ec2 = epoch_change::new_attempt(&service, nodes, 3, nodes, 3, 60_000_000, vector[], vector[pq_request()]);
        assert!(ec2 != ec1, 3);
        record_pq_epoch_change(ec2);
        assert_pq_view(ec2, ec1, @0x0, false, false, 4);

        let bls = epoch_change::new_attempt(&service, nodes, 3, nodes, 3, 60_000_000, vector[], vector[]);
        State[@ace].epoch_change_info = option::some(EpochChangeInfo { triggering_proposal_idx: option::none(), session_addr: bls });
        assert_pq_view(ec2, ec1, bls, false, false, 5);
        record_pq_epoch_change(bls);
        State[@ace].epoch_change_info = option::none();
        assert_pq_view(@0x0, ec2, @0x0, false, false, 6);
    }

    #[test(a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30017, location = Self)]
    /// A PQ proposal needs the retention guard (`init_pq_retention_guard`).
    fun test_pq_proposal_requires_retention_guard(a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        ws.for_each_ref(|w| register_worker(w, true));
        let nodes = ws.map_ref(|w| w.address_of());
        check_proposal(test_state(nodes, vector[]), test_proposal(nodes, vector[], vector[pq_request()]));
    }

    #[test(ace = @0xcafe, other = @0xa1)]
    #[expected_failure(abort_code = 0x10001, location = Self)]
    /// Only the admin can store the retention guard; storing it twice is a no-op.
    fun test_init_pq_retention_guard_admin_only(ace: signer, other: signer) {
        init_pq_retention_guard(&ace);
        init_pq_retention_guard(&ace);
        init_pq_retention_guard(&other);
    }

    #[test_only]
    /// v1 proposal bytes (`new_proposal_v1`): the BCS of every field but `threshold`.
    fun proposal_v1_bcs(p: &ProposedEpochConfig): vector<u8> {
        let bytes = bcs::to_bytes(&p.nodes);
        bytes.append(bcs::to_bytes(&p.epoch_duration_micros));
        bytes.append(bcs::to_bytes(&p.secrets_to_retain));
        bytes.append(bcs::to_bytes(&p.new_secrets));
        bytes.append(bcs::to_bytes(&p.description));
        bytes.append(bcs::to_bytes(&p.target_epoch));
        bytes
    }

    #[test_only]
    /// The admin proposes; the first `proposal_quorum(n)` workers vote.
    fun propose_and_pass(proposer: &signer, ws: &vector<signer>, proposal: ProposedEpochConfig) {
        new_proposal_v1(proposer, proposal_v1_bcs(&proposal));
        let n = State[@ace].cur_nodes.length();
        let voting_session = State[@ace].proposals[n].borrow().voting_session;
        range(0, proposal_quorum(n)).for_each(|i| voting::vote(&ws[i], voting_session));
    }

    #[test_only]
    /// Every worker registers a share key for epoch change `ec`.
    fun register_keys(ws: &vector<signer>, ec: address) {
        ws.for_each_ref(|w| pq_share_key::register(w, ec, pq_share_key::test_xwing_ek_bytes(2)));
    }

    #[test_only]
    fun running_epoch_change(): address {
        State[@ace].epoch_change_info.borrow().session_addr
    }

    #[test_only]
    /// Attempt 2 of `test_failed_attempt_rolls_back_and_retries`: every worker registers a key
    /// for it and it reaches DONE; returns the new PQ secret.
    fun complete_pq_attempt(ws: &vector<signer>, ec: address): address acquires State, SignerStore, PqEpochChanges {
        register_keys(ws, ec);
        range(0, 4).for_each(|_| epoch_change::touch_for_testing(ec));
        let (_, dkgs) = epoch_change::subsessions_for_testing(ec);
        let pq = dkgs[0];
        range(0, 5).for_each(|_| pq_dkg::touch(pq));
        let vss = pq_dkg::vss_sessions_for_testing(pq);
        range(0, 4).for_each(|i| pq_vss::deal_and_ack_for_testing(&ws[i], vss[i], ws));
        pq_dkg::touch(pq); // every session closed: DONE with Q = all four
        epoch_change::touch_for_testing(ec);
        assert!(epoch_change::completed(ec), 100);
        assert_pq_view(@0x0, @0x0, ec, true, false, 102); // DONE, not yet applied: still running
        pq
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// FAILED attempts roll the network back and a retry is a new epoch change:
    /// 1. A PQ-secret proposal passes; attempt 1 waits for keys; nobody registers, so it FAILS
    ///    at the AWAIT_KEYS deadline; `state_view_v1_bcs` shows it FAILED until `touch` keeps
    ///    epoch 0, records nothing, drops the proposal (the admin may propose again) and
    ///    unprotects attempt 1.
    /// 2. The admin re-proposes; attempt 2 reaches DONE: epoch 1, attempt 2 current.
    /// 3. The scheduled resharing of the PQ secret (attempt 3) stalls and hits the overall
    ///    deadline: rollback to epoch 1 with its secret and current epoch change; the next
    ///    `touch` starts attempt 4. Protected epoch changes follow (current, previous,
    ///    pending), and registration never prunes them.
    /// 4. Once two later epochs have passed, attempt 2 is neither current nor previous.
    fun test_failed_attempt_rolls_back_and_retries(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer,
    ) acquires State, SignerStore, PqEpochChanges, PqRetentionGuard {
        timestamp::set_time_has_started_for_testing(&framework);
        aptos_framework::randomness::initialize_for_testing(&framework);
        let ws = vector[a, b, c, d];
        ws.for_each_ref(|w| register_worker(w, true)); // bootstrap keys, so the proposal validates
        let nodes = ws.map_ref(|w| w.address_of());
        start_initial_epoch_v1(&ace, nodes, 1_000_000);
        let proposal = test_proposal(nodes, vector[], vector[pq_request()]);
        assert_pq_view(@0x0, @0x0, @0x0, false, false, 30);

        // 1. Attempt 1 fails at the AWAIT_KEYS deadline.
        propose_and_pass(&ace, &ws, proposal);
        touch();
        let ec1 = running_epoch_change();
        assert_pq_view(@0x0, @0x0, ec1, true, false, 1);
        assert!(pq_share_key::protected_epoch_changes() == vector[ec1], 0);
        timestamp::fast_forward_seconds(600);
        epoch_change::touch_for_testing(ec1);
        assert!(epoch_change::failed(ec1) && epoch_change::failure_reason(ec1) == 1, 2);
        assert_pq_view(@0x0, @0x0, ec1, true, true, 3); // FAILED, not rolled back yet
        touch();
        let state = &State[@ace];
        assert!(state.epoch == 0 && state.epoch_change_info.is_none() && state.secrets.is_empty(), 4);
        assert!(state.cur_nodes == nodes && state.proposals[4].is_none(), 5);
        assert_pq_view(@0x0, @0x0, @0x0, false, false, 6);
        assert!(pq_share_key::protected_epoch_changes().is_empty(), 7);

        // 2. Retry: a new proposal, attempt 2 (a new session), reaches DONE.
        propose_and_pass(&ace, &ws, proposal);
        touch();
        let ec2 = running_epoch_change();
        assert!(ec2 != ec1 && pq_share_key::protected_epoch_changes() == vector[ec2], 11);
        let pq = complete_pq_attempt(&ws, ec2);
        touch();
        let state = &State[@ace];
        assert!(state.epoch == 1 && state.secrets == vector[pq] && state.epoch_change_info.is_none(), 13);
        assert_pq_view(ec2, @0x0, @0x0, false, false, 14);
        assert!(pq_share_key::protected_epoch_changes() == vector[ec2], 15);

        // 3. The scheduled resharing (attempt 3) stalls: nobody registers a key for it, and
        //    nobody touches the epoch change; the overall deadline is applied by network::touch.
        timestamp::fast_forward_seconds(60);
        touch();
        let ec3 = running_epoch_change();
        assert!(epoch_change::requires_pq_keys(ec3) && epoch_change::pq_needs_key(ec3, nodes[0]), 20);
        assert!(pq_share_key::protected_epoch_changes() == vector[ec2, ec3], 21);
        // Registration never prunes protected keys: a registers 4 more (MAX_RETAINED_KEYS = 4).
        many_addrs(4).for_each(|ec| pq_share_key::register(&ws[0], ec, pq_share_key::test_xwing_ek_bytes(3)));
        assert!(pq_share_key::has_key_for(nodes[0], ec2) && !pq_share_key::has_key_for(nodes[0], @0x0), 22);
        timestamp::fast_forward_seconds(3599);
        touch();
        assert_pq_view(ec2, @0x0, ec3, true, false, 23);
        timestamp::fast_forward_seconds(1);
        touch();
        assert!(epoch_change::failed(ec3) && epoch_change::failure_reason(ec3) == 3, 24);
        let state = &State[@ace];
        assert!(state.epoch == 1 && state.secrets == vector[pq] && state.epoch_change_info.is_none(), 25);
        assert_pq_view(ec2, @0x0, @0x0, false, false, 26);
        assert!(pq_share_key::protected_epoch_changes() == vector[ec2], 27);
        // The epoch is still overdue, so the next touch starts a new attempt.
        touch();
        let ec4 = running_epoch_change();
        assert!(ec4 != ec3 && ec4 != ec2, 28);

        // 4. Two later epochs (recorded directly here) move attempt 2 out.
        let service = SignerStore[@ace].extend_ref.generate_signer_for_extending();
        let bls = epoch_change::new_attempt(&service, nodes, 3, nodes, 3, 60_000_000, vector[], vector[]);
        record_pq_epoch_change(bls);
        assert_pq_view(@0x0, ec2, ec4, true, false, 40); // previous
        record_pq_epoch_change(bls);
        assert_pq_view(@0x0, @0x0, ec4, true, false, 41);
    }
}
