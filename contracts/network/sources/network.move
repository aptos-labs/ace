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
    use aptos_framework::account::{Self, SignerCapability};
    use aptos_framework::code;
    use aptos_framework::resource_account;
    use aptos_std::table::{Self, Table};
    use ace::package_storage::{Self, PackageRef};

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
    /// A proposal involving a post-quantum secret before the admin ran `init_pq_label_guard`
    /// (needed to keep the active and in-progress epoch keys from being pruned).
    const E_PQ_LABEL_GUARD_MISSING: u64 = 23;
    const E_INVALID_PUBLISH_PLAN: u64 = 24;
    const E_PUBLISHER_NOT_CONFIGURED: u64 = 25;
    const E_PROPOSAL_EXECUTING: u64 = 26;
    const E_STALE_PROPOSAL: u64 = 27;

    const STATE__PUBLISH_PACKAGES: u8 = 1;

    /// Separate resources preserve the existing Network state and BCS layouts.
    struct Governance has key {
        plans: Table<address, ProposalPlan>,
        publication: Option<Publication>,
        active_features: vector<u64>,
    }

    /// Separate from the existing proposal and governance layouts for same-address upgrades.
    struct ManualProposalSequence has key {
        accepted: u64,
        bases: Table<address, u64>,
    }

    #[event]
    struct ManualProposalAccepted has drop, store {
        voting_session: address,
        sequence: u64,
    }

    struct ProposalPlan has copy, drop, store {
        proposer: address,
        packages: vector<PackageRef>,
        features: vector<u64>,
        publish_before: u64,
    }

    struct Publication has copy, drop, store {
        proposal_idx: u64,
        next_package_idx: u64,
    }

    struct Publisher has key {
        capability: SignerCapability,
    }

    #[event]
    struct PackagePublished has drop, store {
        proposal: address,
        index: u64,
    }

    #[event]
    struct PublicationExpired has drop, store {
        proposal: address,
        packages_published: u64,
    }

    struct ProposalState has store, drop {
        proposal: ProposedEpochConfig,
        voting_session: address,
    }

    struct EpochChangeInfo has store, drop {
        triggering_proposal_idx: Option<u64>,
        session_addr: address,
    }

    /// Labels (`pq_share_key` key_epoch) of the workers' per-epoch X-Wing keys. Every epoch-change
    /// attempt gets the next value of a monotonic counter (unique per attempt, starting at 1; 0
    /// means "none" and is the nodes' bootstrap label). At DONE the successful attempt's label
    /// becomes `current`: each worker's key under it is the request-envelope key for the epoch.
    /// A separate resource (lazily created at the service account) keeps `State`'s layout
    /// upgrade-compatible.
    struct PqKeyLabels has key {
        /// Label of the most recent attempt (0 = none yet).
        last_assigned: u64,
        /// Label of the attempt that started the current epoch (0 = none: epoch 0, or the epoch
        /// was entered without a PQ secret).
        current: u64,
        /// `current` of the previous epoch (buffer window).
        previous: u64,
    }

    /// Capability to set `pq_share_key`'s protected labels (the keys that registration never
    /// prunes). Stored at @ace by `start_initial_epoch` or, for a network started before PQ
    /// support, by the admin's one-time `init_pq_label_guard`.
    struct PqLabelGuard has key {
        guard: pq_share_key::LabelGuard,
    }

    #[event]
    /// An epoch-change attempt FAILED: the network stays in epoch `epoch` with its committee and
    /// secrets, does not record the attempt's key label, and may start a new attempt (which gets
    /// a new label). `triggering_proposal_idx` is the dropped proposal slot, if any.
    struct EpochChangeAbandoned has drop, store {
        epoch: u64,
        session_addr: address,
        key_label: u64,
        triggering_proposal_idx: Option<u64>,
    }

    struct State has key {
        epoch: u64,
        epoch_start_time_micros: u64,
        epoch_duration_micros: u64,
        cur_nodes: vector<address>,
        cur_threshold: u64,
        secrets: vector<address>,
        /// Slots 0..<n belong to current members, slot n to the admin.
        proposals: vector<Option<ProposalState>>,
        epoch_change_info: Option<EpochChangeInfo>,
    }

    struct SignerStore has key {
        extend_ref: ExtendRef,
    }

    struct ProposedEpochConfig has store, drop, copy {
        nodes: vector<address>,
        threshold: u64,
        epoch_duration_micros: u64,
        /// Stable keypair IDs. Legacy clients may submit the current session addresses.
        secrets_to_retain: vector<address>,
        /// Each results in a DKG in epoch change.
        new_secrets: vector<secret_usage::SecretRequest>,
        /// limit: 1024 bytes
        description: String,
        /// Epoch of submission. This field retains its existing wire position.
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
        /// Current member slots, then the admin slot.
        proposals: vector<Option<ProposalView>>,
        epoch_change_info: Option<EpochChangeView>,
    }

    // Single BCS-encoded snapshot covering network::State plus all sub-protocol data nodes
    // need to make local decisions (touch, epoch-change-nxt membership, proposal vote status).
    #[view]
    public fun state_view_v0_bcs(): vector<u8> {
        bcs::to_bytes(&build_state_view_v0())
    }

    fun build_state_view_v0(): StateViewV0 {
        let state = &State[@ace];

        let proposals = vector[];
        let service = if (exists<SignerStore>(@ace)) service_account_addr() else @0x0;
        let publication = if (exists<Governance>(service)) Governance[service].publication else option::none();
        let i = 0;
        while (i < state.proposals.length()) {
            let p = &state.proposals[i];
            if (p.is_none()) {
                proposals.push_back(option::none());
            } else {
                let ps = p.borrow();
                let (votes, _) = voting::session_votes_and_threshold(ps.voting_session);
                let threshold = quorum(state.cur_nodes.length());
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
                    voting_passed: (publication.is_some() && publication.borrow().proposal_idx == i)
                        || (num_votes >= threshold && executable(state, ps, publish_deadline(service, ps.voting_session))),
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

    entry fun start_initial_epoch(ace: &signer, nodes: vector<address>, threshold: u64, resharing_interval_secs: u64) {
        assert!(@ace == ace.address_of(), error::invalid_argument(E_ONLY_ADMIN_CAN_DO_THIS));
        let n = nodes.length();
        let t = threshold;
        assert!(t >= 2 && 2*t > n && t <= n, error::invalid_argument(E_INVALID_SECRET_SHARING_PARAMETERS));
        assert!(resharing_interval_secs >= MIN_RESHARING_INTERVAL_SECS, error::invalid_argument(E_INVALID_RESHARING_INTERVAL));
        assert_distinct_nodes(&nodes);
        nodes.for_each(|node| {
            assert!(worker_config::has_pke_enc_key(node), error::invalid_argument(E_INVALID_NODE));
        });

        let object_ref = object::create_sticky_object(@ace);
        let extend_ref = object_ref.generate_extend_ref();
        move_to(ace, SignerStore {
            extend_ref,
        });
        init_pq_label_guard(ace);

        let epoch_start_time_micros = timestamp::now_microseconds();
        move_to(ace, State {
            epoch: 0,
            epoch_start_time_micros,
            epoch_duration_micros: resharing_interval_secs * 1_000_000,
            cur_nodes: nodes,
            cur_threshold: threshold,
            secrets: vector[],
            proposals: range(0, n+1).map(|_| option::none()),
            epoch_change_info: option::none(),
        });
    }

    /// Admin, idempotent: store the `pq_share_key` label guard at @ace. `start_initial_epoch`
    /// does this; a network started before PQ support needs it once before its first PQ proposal.
    entry fun init_pq_label_guard(ace: &signer) {
        assert!(@ace == ace.address_of(), error::invalid_argument(E_ONLY_ADMIN_CAN_DO_THIS));
        if (!exists<PqLabelGuard>(@ace)) {
            move_to(ace, PqLabelGuard { guard: pq_share_key::new_label_guard(ace) });
        };
    }

    /// Keep the epoch keys under the current, previous and pending labels from being pruned
    /// (`pq_share_key` retention): the active request-envelope key, the buffer-window key and
    /// the running attempt's key. Keys of failed attempts lose protection. Called when an attempt
    /// starts, at DONE and at FAILED. No-op without the guard (then no PQ secret exists).
    fun sync_protected_labels(pending: u64) {
        if (!exists<PqLabelGuard>(@ace)) return;
        let addr = service_account_addr();
        let (current, previous) = if (exists<PqKeyLabels>(addr)) {
            (PqKeyLabels[addr].current, PqKeyLabels[addr].previous)
        } else {
            (0, 0)
        };
        pq_share_key::set_protected_labels(&PqLabelGuard[@ace].guard, vector[current, previous, pending]);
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

    /// The key label of a new epoch-change attempt.
    fun next_pq_key_label(service_account: &signer): u64 {
        let addr = service_account.address_of();
        if (!exists<PqKeyLabels>(addr)) {
            move_to(service_account, PqKeyLabels { last_assigned: 0, current: 0, previous: 0 });
        };
        let labels = &mut PqKeyLabels[addr];
        labels.last_assigned += 1;
        labels.last_assigned
    }

    /// At DONE: the attempt's label (0 for a BLS-only transition) becomes the current one.
    fun record_pq_key_label(label: u64) {
        let addr = service_account_addr();
        if (!exists<PqKeyLabels>(addr)) return; // only for sessions created before PqKeyLabels
        let labels = &mut PqKeyLabels[addr];
        labels.previous = labels.current;
        labels.current = label;
    }

    #[view]
    /// (current, previous, pending) PQ key labels (`pq_share_key` key_epoch; 0 = none).
    /// `current`: each worker's key under this label is its X-Wing key for the current epoch (the
    /// request-envelope key; do not use the worker's latest key, which may belong to a running
    /// transition). `previous`: the previous epoch's (buffer window). `pending`: the label of the
    /// running epoch-change attempt (0 if none, if it involves no PQ secret, or if it FAILED);
    /// `epoch_change::pq_needs_key` tells which nodes must register a key under it.
    /// Any label above max(current, previous) other than `pending` belongs to an abandoned
    /// attempt: its keys and seeds may be erased.
    public fun pq_key_labels(): (u64, u64, u64) {
        let state = &State[@ace];
        let pending = if (state.epoch_change_info.is_some()) {
            let session = state.epoch_change_info.borrow().session_addr;
            if (epoch_change::failed(session)) 0 else epoch_change::pq_key_epoch_of(session)
        } else {
            0
        };
        let addr = service_account_addr();
        if (!exists<PqKeyLabels>(addr)) return (0, 0, pending);
        let labels = &PqKeyLabels[addr];
        (labels.current, labels.previous, pending)
    }

    /// One-time handoff for a resource-account deployment. Retrieval also zeroes its auth key.
    entry fun seal_upgrade_authority(ace: &signer, resource_account_origin: address) {
        assert!(ace.address_of() == @ace, error::permission_denied(E_ONLY_ADMIN_CAN_DO_THIS));
        let capability = resource_account::retrieve_resource_account_cap(ace, resource_account_origin);
        // Aptos resource accounts reserve themselves as the signer-offer recipient.
        // A bootstrap signer must never leave an offer to a different account.
        assert!(!account::is_signer_capability_offered(@ace)
            || account::get_signer_capability_offer_for(@ace) == @ace,
            error::invalid_state(E_INVALID_PUBLISH_PLAN));
        move_to(ace, Publisher { capability });
    }

    fun init_governance(service: &signer) {
        if (!exists<Governance>(service.address_of())) {
            move_to(service, Governance {
                plans: table::new(),
                publication: option::none(),
                active_features: vector[],
            });
        };
    }

    fun init_manual_proposal_sequence(service: &signer): bool {
        if (exists<ManualProposalSequence>(service.address_of())) return false;
        move_to(service, ManualProposalSequence { accepted: 0, bases: table::new() });
        true
    }

    #[view]
    /// Returns the accepted count (A) and the pending proposal's base count (B), if recorded.
    public fun manual_proposal_sequence(voting_session: address): (u64, Option<u64>) {
        let service = service_account_addr();
        if (!exists<ManualProposalSequence>(service)) return (0, option::none());
        let sequence = &ManualProposalSequence[service];
        let base = if (sequence.bases.contains(voting_session)) {
            option::some(*sequence.bases.borrow(voting_session))
        } else option::none();
        (sequence.accepted, base)
    }

    fun executing_manual_proposal(state: &State, book: &Governance): Option<u64> {
        if (book.publication.is_some()) {
            option::some(book.publication.borrow().proposal_idx)
        } else if (state.epoch_change_info.is_some()) {
            state.epoch_change_info.borrow().triggering_proposal_idx
        } else option::none()
    }

    fun quorum(n: u64): u64 {
        n - (n - 1) / 3
    }

    #[view]
    public fun publication_progress(): (u8, Option<address>, u64, u64) {
        let service = service_account_addr();
        if (!exists<Governance>(service)) return (0, option::none(), 0, 0);
        let book = &Governance[service];
        if (book.publication.is_none()) return (0, option::none(), 0, 0);
        let progress = book.publication.borrow();
        let session = State[@ace].proposals[progress.proposal_idx].borrow().voting_session;
        (STATE__PUBLISH_PACKAGES, option::some(session),
            progress.next_package_idx, book.plans.borrow(session).packages.length())
    }

    #[view]
    public fun feature_enabled(feature: u64): bool {
        let service = service_account_addr();
        exists<Governance>(service) && Governance[service].active_features.contains(&feature)
    }

    #[view]
    public fun proposal_upgrade(voting_session: address): (vector<PackageRef>, vector<u64>, u64) {
        let service = service_account_addr();
        if (!exists<Governance>(service) || !Governance[service].plans.contains(voting_session)) {
            return (vector[], vector[], 0)
        };
        let plan = Governance[service].plans.borrow(voting_session);
        (plan.packages, plan.features, plan.publish_before)
    }

    #[randomness]
    /// Progresses at most one publish request per transaction. DKG/DKR starts on a later touch.
    entry fun touch() {
        let state = &mut State[@ace];
        let service = SignerStore[@ace].extend_ref.generate_signer_for_extending();
        init_governance(&service);
        let book = &mut Governance[service.address_of()];
        let upgraded = init_manual_proposal_sequence(&service);
        let sequence = &mut ManualProposalSequence[service.address_of()];
        if (upgraded) {
            // An in-flight proposal can itself have published this version of Network.
            let executing = executing_manual_proposal(state, book);
            if (executing.is_some()) {
                accept_manual_proposal(state, book, sequence, &service, *executing.borrow());
            };
        };

        if (state.epoch_change_info.is_some()) {
            let session = state.epoch_change_info.borrow().session_addr;
            if (epoch_change::completed(session)) {
                let triggering = state.epoch_change_info.extract().triggering_proposal_idx;
                let (nodes, threshold, secrets, duration) = epoch_change::results(session);
                record_pq_key_label(epoch_change::pq_key_epoch_of(session));
                if (triggering.is_some()) {
                    let idx = *triggering.borrow();
                    let vote = state.proposals[idx].borrow().voting_session;
                    if (book.plans.contains(vote)) {
                        let plan = book.plans.remove(vote);
                        plan.features.for_each(|id| {
                            if (!book.active_features.contains(&id)) book.active_features.push_back(id);
                        });
                    };
                    forget_proposal_base(sequence, vote);
                    state.proposals[idx] = option::none();
                };
                retain_pending_proposals(state, book, sequence, &service, &nodes);
                state.epoch += 1;
                state.epoch_start_time_micros = timestamp::now_microseconds();
                state.cur_nodes = nodes;
                state.cur_threshold = threshold;
                state.secrets = secrets;
                state.epoch_duration_micros = duration;
                sync_protected_labels(0);
            } else if (epoch_change::check_failed(session)) {
                let EpochChangeInfo { triggering_proposal_idx, session_addr } = state.epoch_change_info.extract();
                if (triggering_proposal_idx.is_some()) {
                    discard_proposal(state, book, sequence, &service, *triggering_proposal_idx.borrow());
                };
                event::emit(EpochChangeAbandoned {
                    epoch: state.epoch, session_addr, key_label: epoch_change::pq_key_epoch_of(session_addr),
                    triggering_proposal_idx,
                });
                sync_protected_labels(0);
            };
            return
        };

        if (book.publication.is_some()) {
            advance_publication(state, book, sequence, &service);
            return
        };

        let i = 0;
        while (i < state.proposals.length()) {
            let slot = &state.proposals[i];
            if (slot.is_some()) {
                let proposal = slot.borrow();
                let vote = proposal.voting_session;
                voting::sync_electorate(&service, vote, state.cur_nodes, quorum(state.cur_nodes.length()));
                let (votes, _) = voting::session_votes_and_threshold(vote);
                let deadline = if (book.plans.contains(vote)) book.plans.borrow(vote).publish_before else 0;
                if (votes.filter(|approved| *approved).length() >= quorum(state.cur_nodes.length())
                    && executable(state, proposal, deadline)
                    && proposal_base(sequence, vote) == sequence.accepted) {
                    accept_manual_proposal(state, book, sequence, &service, i);
                    if (book.plans.contains(vote) && !book.plans.borrow(vote).packages.is_empty()) {
                        book.publication = option::some(Publication { proposal_idx: i, next_package_idx: 0 });
                        advance_publication(state, book, sequence, &service);
                    } else {
                        start_proposed_epoch(state, &service, i);
                    };
                    return
                };
            };
            i += 1;
        };

        if (timestamp::now_microseconds() - state.epoch_start_time_micros >= state.epoch_duration_micros) {
            let session = epoch_change::new_session_with_key_epoch(
                &service, next_pq_key_label(&service), state.cur_nodes, state.cur_threshold,
                state.cur_nodes, state.cur_threshold, state.epoch_duration_micros, state.secrets, vector[],
            );
            state.epoch_change_info = option::some(EpochChangeInfo {
                triggering_proposal_idx: option::none(), session_addr: session,
            });
            sync_protected_labels(epoch_change::pq_key_epoch_of(session));
        }
    }

    fun proposal_base(sequence: &ManualProposalSequence, vote: address): u64 {
        // Proposals submitted before this package introduced the counter belong to round zero.
        *sequence.bases.borrow_with_default(vote, &0)
    }

    fun accept_manual_proposal(
        state: &mut State, book: &mut Governance, sequence: &mut ManualProposalSequence, service: &signer, winner: u64,
    ) {
        let vote = state.proposals[winner].borrow().voting_session;
        let base = proposal_base(sequence, vote);
        assert!(base == sequence.accepted, error::invalid_state(E_STALE_PROPOSAL));
        sequence.bases.upsert(vote, base);
        sequence.accepted += 1;
        range(0, state.proposals.length()).for_each(|idx| {
            if (idx != winner && state.proposals[idx].is_some()) {
                discard_proposal(state, book, sequence, service, idx);
            };
        });
        event::emit(ManualProposalAccepted { voting_session: vote, sequence: sequence.accepted });
    }

    fun advance_publication(
        state: &mut State, book: &mut Governance, sequence: &mut ManualProposalSequence, service: &signer,
    ) {
        let progress = *book.publication.borrow();
        let idx = progress.proposal_idx;
        let vote = state.proposals[idx].borrow().voting_session;
        let plan = book.plans.borrow(vote);
        if (timestamp::now_microseconds() >= plan.publish_before) {
            book.publication = option::none();
            discard_proposal(state, book, sequence, service, idx);
            event::emit(PublicationExpired { proposal: vote, packages_published: progress.next_package_idx });
            return
        };

        if (progress.next_package_idx == plan.packages.length()) {
            book.publication = option::none();
            start_proposed_epoch(state, service, idx);
            return
        };

        let publisher = account::create_signer_with_capability(&Publisher[@ace].capability);
        let (metadata, modules) = package_storage::payload(&plan.packages[progress.next_package_idx]);
        code::publish_package_txn(&publisher, metadata, modules);
        book.publication.borrow_mut().next_package_idx += 1;
        event::emit(PackagePublished { proposal: vote, index: progress.next_package_idx });
    }

    fun start_proposed_epoch(state: &mut State, service: &signer, idx: u64) {
        let proposal = state.proposals[idx].borrow().proposal;
        let retained = resolve_retained(state, &proposal.secrets_to_retain);
        let session = epoch_change::new_session_with_key_epoch(
            service, next_pq_key_label(service), state.cur_nodes, state.cur_threshold,
            proposal.nodes, proposal.threshold, proposal.epoch_duration_micros,
            retained.destroy_some(), proposal.new_secrets,
        );
        state.epoch_change_info = option::some(EpochChangeInfo {
            triggering_proposal_idx: option::some(idx), session_addr: session,
        });
        sync_protected_labels(epoch_change::pq_key_epoch_of(session));
    }

    fun forget_proposal_base(sequence: &mut ManualProposalSequence, vote: address) {
        if (sequence.bases.contains(vote)) {
            sequence.bases.remove(vote);
        };
    }

    fun cancel_proposal(book: &mut Governance, sequence: &mut ManualProposalSequence, service: &signer, vote: address) {
        if (book.plans.contains(vote)) {
            book.plans.remove(vote);
        };
        forget_proposal_base(sequence, vote);
        voting::cancel(service, vote);
    }

    fun discard_proposal(
        state: &mut State, book: &mut Governance, sequence: &mut ManualProposalSequence, service: &signer, idx: u64,
    ) {
        cancel_proposal(book, sequence, service, state.proposals[idx].extract().voting_session);
    }

    fun retain_pending_proposals(
        state: &mut State, book: &mut Governance, sequence: &mut ManualProposalSequence, service: &signer,
        next: &vector<address>,
    ) {
        let old_slots = std::mem::replace(&mut state.proposals, vector[]);
        let slots = range(0, next.length()+1).map(|_| option::none());
        // A proposal is a complete next configuration, including an explicit committee.
        // Carrying it past a membership change could restore the previous committee.
        let same_committee = next.length() == state.cur_nodes.length()
            && next.all(|node| state.cur_nodes.contains(node));
        let idx = 0;
        while (idx < old_slots.length()) {
            let previous_idx = idx;
            idx += 1;
            let slot = &mut old_slots[previous_idx];
            if (slot.is_some()) {
                let draft = slot.extract();
                let vote = draft.voting_session;
                if (same_committee) {
                    if (!book.plans.contains(vote)) {
                        let legacy_proposer = if (previous_idx < state.cur_nodes.length()) {
                            state.cur_nodes[previous_idx]
                        } else @ace;
                        book.plans.add(vote, empty_plan(legacy_proposer));
                        normalize_retain_ids(state, &mut draft.proposal);
                    };
                    let proposer = book.plans.borrow(vote).proposer;
                    let (member, new_idx) = next.find(|node| *node == proposer);
                    if (member || proposer == @ace) {
                        voting::sync_electorate(service, vote, *next, quorum(next.length()));
                        slots[if (member) new_idx else next.length()] = option::some(draft);
                        continue
                    };
                };
                cancel_proposal(book, sequence, service, vote);
            };
        };
        state.proposals = slots;
    }

    fun empty_plan(proposer: address): ProposalPlan {
        ProposalPlan { proposer, packages: vector[], features: vector[], publish_before: 0 }
    }

    #[randomness]
    entry fun new_proposal(proposer: &signer, proposal_bcs: vector<u8>) {
        record_proposal(proposer, proposal_bcs, empty_plan(proposer.address_of()));
    }

    #[randomness]
    entry fun new_upgrade_proposal(
        proposer: &signer, proposal_bcs: vector<u8>, uploaders: vector<address>,
        package_digests: vector<vector<u8>>, features: vector<u64>, publish_before: u64,
    ) {
        assert!(exists<Publisher>(@ace), error::invalid_state(E_PUBLISHER_NOT_CONFIGURED));
        assert!(!uploaders.is_empty() && uploaders.length() == package_digests.length()
            && timestamp::now_microseconds() < publish_before, E_INVALID_PUBLISH_PLAN);
        let packages = range(0, uploaders.length()).map(|i| {
            package_storage::sealed_ref(uploaders[i], package_digests[i])
        });
        record_proposal(proposer, proposal_bcs, ProposalPlan {
            proposer: proposer.address_of(), packages, features, publish_before,
        });
    }

    #[lint::allow_unsafe_randomness]
    fun record_proposal(proposer: &signer, proposal_bcs: vector<u8>, plan: ProposalPlan) {
        let state = &mut State[@ace];
        let proposer_addr = proposer.address_of();
        let (member, node_idx) = state.cur_nodes.find(|node| *node == proposer_addr);
        assert!(@ace == proposer_addr || member, error::permission_denied(E_ONLY_ADMIN_OR_CURRENT_NODE_CAN_PROPOSE));
        let service = SignerStore[@ace].extend_ref.generate_signer_for_extending();
        init_governance(&service);
        let book = &mut Governance[service.address_of()];
        // The next round must be proposed against the configuration after this handoff.
        assert!(executing_manual_proposal(state, book).is_none(), error::invalid_state(E_PROPOSAL_EXECUTING));
        init_manual_proposal_sequence(&service);
        let sequence = &mut ManualProposalSequence[service.address_of()];
        let proposal = proposal_from_bcs(proposal_bcs);
        proposal.target_epoch = state.epoch;
        validate_proposal(state, &proposal);
        normalize_retain_ids(state, &mut proposal);

        let idx = if (member) node_idx else state.cur_nodes.length();
        if (state.proposals[idx].is_some()) {
            discard_proposal(state, book, sequence, &service, idx);
        };
        let voting_session = voting::new_session(&service, state.cur_nodes, quorum(state.cur_nodes.length()));
        book.plans.add(voting_session, plan);
        sequence.bases.add(voting_session, sequence.accepted);
        state.proposals[idx] = option::some(ProposalState { proposal, voting_session });
        if (member) voting::vote(proposer, voting_session);
    }

    fun publish_deadline(service: address, voting_session: address): u64 {
        if (exists<Governance>(service) && Governance[service].plans.contains(voting_session)) {
            Governance[service].plans.borrow(voting_session).publish_before
        } else {
            0
        }
    }

    fun executable(state: &State, draft: &ProposalState, deadline: u64): bool {
        (deadline == 0 || timestamp::now_microseconds() < deadline)
            && resolve_retained(state, &draft.proposal.secrets_to_retain).is_some()
    }

    fun assert_distinct_nodes(nodes: &vector<address>) {
        let seen = vector[];
        nodes.for_each_ref(|node| {
            assert!(!seen.contains(node), error::invalid_argument(E_INVALID_NODE));
            seen.push_back(*node);
        });
    }

    fun resolve_retained(state: &State, ids: &vector<address>): Option<vector<address>> {
        let resolved = vector[];
        let i = 0;
        while (i < ids.length()) {
            let requested = ids[i];
            let (found, idx) = state.secrets.find(|session| {
                if (*session == requested) true else {
                    let (id, _, _, _) = secret_keypair_id_scheme_usage_and_note(*session);
                    id == requested
                }
            });
            if (!found || resolved.contains(&state.secrets[idx])) return option::none();
            resolved.push_back(state.secrets[idx]);
            i += 1;
        };
        option::some(resolved)
    }

    fun normalize_retain_ids(state: &State, proposal: &mut ProposedEpochConfig) {
        let resolved = resolve_retained(state, &proposal.secrets_to_retain);
        if (resolved.is_some()) {
            proposal.secrets_to_retain = resolved.destroy_some().map(|session| {
                let (id, _, _, _) = secret_keypair_id_scheme_usage_and_note(session);
                id
            });
        };
    }

    fun proposal_from_bcs(proposal_bcs: vector<u8>): ProposedEpochConfig {
        let stream = bcs_stream::new(proposal_bcs);
        let proposal = ProposedEpochConfig {
            nodes: bcs_stream::deserialize_vector(&mut stream, |stream| bcs_stream::deserialize_address(stream)),
            threshold: bcs_stream::deserialize_u64(&mut stream),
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
        assert!(string::length(&proposal.description) <= MAX_DESCRIPTION_BYTES, error::invalid_argument(E_DESCRIPTION_TOO_LONG));

        // Validate nodes and threshold.
        let n = proposal.nodes.length();
        let t = proposal.threshold;
        assert!(t >= 2 && 2*t > n && t <= n, error::invalid_argument(E_INVALID_SECRET_SHARING_PARAMETERS));

        assert_distinct_nodes(&proposal.nodes);
        let retained = resolve_retained(state, &proposal.secrets_to_retain);
        assert!(retained.is_some(), error::invalid_argument(E_CAN_ONLY_RETAIN_ACTIVE_SECRET));

        // Post-quantum secrets: the threshold is derived from n (pq_dkg / pq_dkr ignore
        // `proposal.threshold`), the committee must be in [4, 20], and every node needs a
        // per-epoch share key to receive PQ shares.
        let involves_pq = retained.destroy_some().any(|secret| epoch_change::is_pq_secret(*secret))
            || proposal.new_secrets.any(|request| secret_usage::request_is_pq(request));
        if (involves_pq) {
            assert!(pq_vss::committee_size_supported(n), error::invalid_argument(E_PQ_COMMITTEE_SIZE_UNSUPPORTED));
            assert!(exists<PqLabelGuard>(@ace), error::invalid_state(E_PQ_LABEL_GUARD_MISSING));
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

    }

    // ── Tests ────────────────────────────────────────────────────────────────

    #[test_only]
    fun test_state(nodes: vector<address>, secrets: vector<address>): State {
        let n = nodes.length();
        State {
            epoch: 0,
            epoch_start_time_micros: 0,
            epoch_duration_micros: 60_000_000,
            cur_threshold: n / 2 + 1,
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
            threshold: n / 2 + 1,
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
    fun register_worker(w: &signer, pq: bool) {
        let ek = vector[1u8, 32u8];
        range(0, 32).for_each(|_| ek.push_back(7));
        worker_config::register_pke_enc_key(w, ek);
        if (pq) pq_share_key::register(w, 1, pq_share_key::test_xwing_ek_bytes(1));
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
        let pq = pq_dkg::new_session(&framework, four, secret_usage::usage_pilvi_dprf_13824_q318(), string::utf8(b""), pq_vss::empty_key_set(1));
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
    fun test_pq_proposal_accepted(ace: signer, a: signer, b: signer, c: signer, d: signer) {
        init_pq_label_guard(&ace);
        let ws = vector[a, b, c, d];
        ws.for_each_ref(|w| register_worker(w, true));
        let nodes = ws.map_ref(|w| w.address_of());
        check_proposal(test_state(nodes, vector[]), test_proposal(nodes, vector[], vector[pq_request()]));
    }

    #[test(ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10016, location = Self)]
    fun test_pq_proposal_requires_share_keys(ace: signer, a: signer, b: signer, c: signer, d: signer) {
        init_pq_label_guard(&ace);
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
    fun test_views_cover_pq_secrets(framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer) {
        aptos_framework::timestamp::set_time_has_started_for_testing(&framework);
        let ws = vector[a, b, c, d];
        ws.for_each_ref(|w| register_worker(w, true));
        let nodes = ws.map_ref(|w| w.address_of());
        let pq = pq_dkg::new_session(&framework, nodes, secret_usage::usage_pilvi_dprf_13824_q318(), string::utf8(b"pq"), pq_vss::empty_key_set(1));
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

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// Every epoch-change attempt gets a fresh key label (a retry never reuses one); the running
    /// attempt's label is `pending`; at DONE the successful attempt's label becomes `current`
    /// and the old one `previous`.
    fun test_pq_key_labels_per_attempt(framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer)
    acquires State, SignerStore, PqKeyLabels {
        timestamp::set_time_has_started_for_testing(&framework);
        let ws = vector[a, b, c, d];
        ws.for_each_ref(|w| register_worker(w, true));
        let nodes = ws.map_ref(|w| w.address_of());
        let object_ref = object::create_sticky_object(@ace);
        move_to(&ace, SignerStore { extend_ref: object_ref.generate_extend_ref() });
        move_to(&ace, test_state(nodes, vector[]));
        let (cur, prev, pending) = pq_key_labels();
        assert!(cur == 0 && prev == 0 && pending == 0, 0);

        let service = SignerStore[@ace].extend_ref.generate_signer_for_extending();
        assert!(next_pq_key_label(&service) == 1, 1);
        let label = next_pq_key_label(&service); // an abandoned attempt's retry
        assert!(label == 2, 2);
        let ec = epoch_change::new_session_with_key_epoch(&service, label, nodes, 3, nodes, 3, 60_000_000, vector[], vector[pq_request()]);
        State[@ace].epoch_change_info = option::some(EpochChangeInfo { triggering_proposal_idx: option::none(), session_addr: ec });
        let (cur, _, pending) = pq_key_labels();
        assert!(cur == 0 && pending == 2, 3);

        record_pq_key_label(epoch_change::pq_key_epoch_of(ec));
        State[@ace].epoch_change_info = option::none();
        let (cur, prev, pending) = pq_key_labels();
        assert!(cur == 2 && prev == 0 && pending == 0, 4);
        assert!(next_pq_key_label(&service) == 3, 5);
        record_pq_key_label(3);
        let (cur, prev, _) = pq_key_labels();
        assert!(cur == 3 && prev == 2, 6);
    }

    #[test(a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x30017, location = Self)]
    /// A PQ proposal needs the label guard (`init_pq_label_guard`).
    fun test_pq_proposal_requires_label_guard(a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        ws.for_each_ref(|w| register_worker(w, true));
        let nodes = ws.map_ref(|w| w.address_of());
        check_proposal(test_state(nodes, vector[]), test_proposal(nodes, vector[], vector[pq_request()]));
    }

    #[test(ace = @0xcafe, other = @0xa1)]
    #[expected_failure(abort_code = 0x10001, location = Self)]
    /// Only the admin can store the label guard; storing it twice is a no-op.
    fun test_init_pq_label_guard_admin_only(ace: signer, other: signer) {
        init_pq_label_guard(&ace);
        init_pq_label_guard(&ace);
        init_pq_label_guard(&other);
    }

    #[test_only]
    fun propose_and_pass(proposer: &signer, ws: &vector<signer>, proposal: ProposedEpochConfig) {
        new_proposal(proposer, bcs::to_bytes(&proposal));
        let slot = State[@ace].cur_nodes.length();
        let voting_session = State[@ace].proposals[slot].borrow().voting_session;
        range(0, 3).for_each(|i| voting::vote(&ws[i], voting_session));
    }

    #[test_only]
    fun register_label(ws: &vector<signer>, label: u64) {
        ws.for_each_ref(|w| pq_share_key::register(w, label, pq_share_key::test_xwing_ek_bytes((label as u8))));
    }

    #[test_only]
    fun running_epoch_change(): address {
        State[@ace].epoch_change_info.borrow().session_addr
    }

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    /// FAILED attempts roll the network back and a retry gets a new label:
    /// 1. A PQ-secret proposal passes; attempt 1 (label 1) waits for keys; nobody registers, so it
    ///    FAILS at the AWAIT_KEYS deadline. `touch` keeps epoch 0, records no label, drops the
    ///    proposal (the admin may propose again) and unprotects label 1.
    /// 2. The admin re-proposes; attempt 2 (label 2) reaches DONE: epoch 1, label 2 current.
    /// 3. The scheduled resharing of the PQ secret (attempt 3) stalls and hits the overall
    ///    deadline: rollback to epoch 1 with its secret and label; the next `touch` starts a
    ///    new attempt with label 4. Protected labels follow (current, previous, pending), and
    ///    registration never prunes them.
    fun test_failed_attempt_rolls_back_and_retries(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer,
    ) {
        timestamp::set_time_has_started_for_testing(&framework);
        aptos_framework::randomness::initialize_for_testing(&framework);
        let ws = vector[a, b, c, d];
        ws.for_each_ref(|w| register_worker(w, false));
        register_label(&ws, 0); // bootstrap keys (label 0), so the proposal validates
        let nodes = ws.map_ref(|w| w.address_of());
        start_initial_epoch(&ace, nodes, 3, 1_000_000);
        let proposal = test_proposal(nodes, vector[], vector[pq_request()]);
        proposal.threshold = 3;

        // 1. Attempt 1 fails at the AWAIT_KEYS deadline.
        propose_and_pass(&ace, &ws, proposal);
        let first_vote = State[@ace].proposals[4].borrow().voting_session;
        let (accepted, base) = manual_proposal_sequence(first_vote);
        assert!(accepted == 0 && base == option::some(0), 30);
        touch();
        let (accepted, base) = manual_proposal_sequence(first_vote);
        assert!(accepted == 1 && base == option::some(0), 31);
        let ec1 = running_epoch_change();
        assert!(epoch_change::pq_key_epoch_of(ec1) == 1, 0);
        let (_, _, pending) = pq_key_labels();
        assert!(pending == 1 && pq_share_key::protected_labels() == vector[1], 1);
        timestamp::fast_forward_seconds(600);
        epoch_change::touch_for_testing(ec1);
        assert!(epoch_change::failed(ec1) && epoch_change::failure_reason(ec1) == 1, 2);
        let (_, _, pending) = pq_key_labels();
        assert!(pending == 0, 3); // a FAILED attempt is not pending
        touch();
        let state = &State[@ace];
        assert!(state.epoch == 0 && state.epoch_change_info.is_none() && state.secrets.is_empty(), 4);
        assert!(state.cur_nodes == nodes && state.proposals[4].is_none(), 5);
        let (cur, prev, pending) = pq_key_labels();
        assert!(cur == 0 && prev == 0 && pending == 0, 6);
        assert!(pq_share_key::protected_labels().is_empty(), 7);

        // 2. Retry: a new proposal, attempt 2 with label 2, reaches DONE.
        let (accepted, base) = manual_proposal_sequence(first_vote);
        assert!(accepted == 1 && base == option::none(), 32);
        propose_and_pass(&ace, &ws, proposal);
        let second_vote = State[@ace].proposals[4].borrow().voting_session;
        let (accepted, base) = manual_proposal_sequence(second_vote);
        assert!(accepted == 1 && base == option::some(1), 33);
        touch();
        let (accepted, base) = manual_proposal_sequence(second_vote);
        assert!(accepted == 2 && base == option::some(1), 34);
        let ec2 = running_epoch_change();
        assert!(ec2 != ec1 && epoch_change::pq_key_epoch_of(ec2) == 2, 10);
        assert!(pq_share_key::protected_labels() == vector[2], 11);
        register_label(&ws, 2);
        range(0, 4).for_each(|_| epoch_change::touch_for_testing(ec2));
        let (_, dkgs) = epoch_change::subsessions_for_testing(ec2);
        let pq = dkgs[0];
        range(0, 5).for_each(|_| pq_dkg::touch(pq));
        let vss = pq_dkg::vss_sessions_for_testing(pq);
        range(0, 4).for_each(|i| pq_vss::deal_and_ack_for_testing(&ws[i], vss[i], &ws));
        pq_dkg::touch(pq); // every session closed: DONE with Q = all four
        epoch_change::touch_for_testing(ec2);
        assert!(epoch_change::completed(ec2), 12);
        touch();
        let state = &State[@ace];
        assert!(state.epoch == 1 && state.secrets == vector[pq] && state.epoch_change_info.is_none(), 13);
        let (cur, prev, pending) = pq_key_labels();
        assert!(cur == 2 && prev == 0 && pending == 0, 14);
        assert!(pq_share_key::protected_labels() == vector[2], 15);

        // 3. The scheduled resharing (attempt 3) stalls: nobody registers label 3, and nobody
        //    touches the epoch change; the overall deadline is applied by network::touch.
        timestamp::fast_forward_seconds(60);
        touch();
        let ec3 = running_epoch_change();
        assert!(epoch_change::pq_key_epoch_of(ec3) == 3 && epoch_change::pq_needs_key(ec3, nodes[0]), 20);
        assert!(pq_share_key::protected_labels() == vector[2, 3], 21);
        // Registration never prunes protected keys: a registers 4 more (MAX_RETAINED_KEYS = 4).
        range(4, 8).for_each(|l| pq_share_key::register(&ws[0], l, pq_share_key::test_xwing_ek_bytes((l as u8))));
        assert!(pq_share_key::has_key_epoch(nodes[0], 2) && !pq_share_key::has_key_epoch(nodes[0], 0), 22);
        timestamp::fast_forward_seconds(3599);
        touch();
        assert!(State[@ace].epoch_change_info.is_some(), 23);
        timestamp::fast_forward_seconds(1);
        touch();
        assert!(epoch_change::failed(ec3) && epoch_change::failure_reason(ec3) == 3, 24);
        let state = &State[@ace];
        assert!(state.epoch == 1 && state.secrets == vector[pq] && state.epoch_change_info.is_none(), 25);
        let (cur, prev, pending) = pq_key_labels();
        assert!(cur == 2 && prev == 0 && pending == 0, 26);
        assert!(pq_share_key::protected_labels() == vector[2], 27);
        // The epoch is still overdue, so the next touch starts a new attempt with a new label.
        touch();
        let ec4 = running_epoch_change();
        assert!(epoch_change::pq_key_epoch_of(ec4) == 4, 28);
    }
}
