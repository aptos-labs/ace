// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// The network: committee, secrets, proposals and epoch changes of one version
/// (docs/auditor/protocols.md §2 and §3).
///
/// A version is published at a resource account; this package is published last, and its
/// `init_module` takes the account's signer capability (which zeroes the account's key), so
/// only this code can sign for the version from then on. The version starts with `activate`,
/// from the handoff in `ace_core::core` (written by the operator at genesis, or by the
/// predecessor version). It runs the network while the core points at it.
///
/// Epochs: a current node proposes an `epoch_spec::EpochSpec` (its proposal is its vote); it
/// passes with n - f votes of the current committee of n, f = floor((n-1)/3). `touch` then
/// starts an epoch change from the current committee to `nodes`, resharing `secrets_to_retain`
/// and creating `new_secrets`. Without a passed proposal, an epoch older than its duration is
/// reshared as is (same committee, every secret). `touch` also advances the running epoch
/// change, and at its end:
/// - DONE: the new epoch starts (epoch + 1, new committee and secrets, the attempt becomes the
///   current epoch change). If the spec names another version X, this version then writes the
///   handoff of the new epoch and calls `core::update(self, X, handoff)`; from then on every
///   entry function here aborts and `X::network::activate` continues from the handoff.
/// - FAILED: roll back: stay in the epoch, drop the triggering proposal (its proposer may
///   propose again) and clear the epoch change, so a new attempt can start. The core keeps
///   pointing here.
module ace::network {
    use std::error;
    use std::option::{Self, Option};
    use std::signer::address_of;
    use std::string::{Self, String};
    use std::vector::range;
    use aptos_framework::account::{Self, SignerCapability};
    use aptos_framework::event;
    use aptos_framework::resource_account;
    use aptos_framework::timestamp;
    use ace::epoch_change;
    use ace::epoch_spec::{Self, EpochSpec};
    use ace::handoff;
    use ace::network_view;
    use ace::pke::EncryptionKey;
    use ace::pq_vss;
    use ace::secret_usage::{Self, Secret, SecretRequest};
    use ace::voting;
    use ace_core::core;

    const MIN_EPOCH_DURATION_SECS: u64 = 30;
    const MAX_U64: u64 = 18446744073709551615;
    const MAX_DESCRIPTION_BYTES: u64 = 1024;

    /// The version has not been activated.
    const E_NOT_ACTIVE: u64 = 1;
    /// Only a current node can propose.
    const E_NOT_A_CURRENT_NODE: u64 = 2;
    const E_EPOCH_CHANGE_IN_PROGRESS: u64 = 3;
    /// The proposal targets another epoch.
    const E_STALE_PROPOSAL: u64 = 4;
    const E_DESCRIPTION_TOO_LONG: u64 = 5;
    /// The proposer already has a proposal in this epoch.
    const E_ALREADY_PROPOSED: u64 = 6;
    /// The spec's version is `@0x0`.
    const E_INVALID_VERSION: u64 = 7;
    /// A committee is outside [4, 20].
    const E_COMMITTEE_SIZE_UNSUPPORTED: u64 = 8;
    const E_DUPLICATE_NODE: u64 = 9;
    /// The epoch duration is below `MIN_EPOCH_DURATION_SECS`.
    /// The core does not point at this version: not yet, or it handed over.
    const E_NOT_CURRENT: u64 = 10;
    const E_EPOCH_TOO_SHORT: u64 = 11;
    /// A secret to retain is not a current secret's keypair id.
    const E_UNKNOWN_SECRET: u64 = 12;
    const E_DUPLICATE_SECRET: u64 = 13;
    /// The handoff's vectors disagree in length, or it has secrets but no epoch change.
    const E_INCONSISTENT_HANDOFF: u64 = 14;
    /// The epoch duration in microseconds does not fit a u64.
    const E_EPOCH_TOO_LONG: u64 = 15;
    /// `activate`: already activated.
    const E_ALREADY_ACTIVE: u64 = 16;

    /// At the version's address, from `init_module`.
    struct Version has key {
        signer_cap: SignerCapability,
        /// The account that created the version's resource account (compiled in as `@deployer`).
        deployer: address,
    }

    struct ProposalState has copy, drop, store {
        epoch_spec: EpochSpec,
        description: String,
        target_epoch: u64,
        voting_session: address,
    }

    struct EpochChangeInfo has copy, drop, store {
        triggering_proposal_idx: Option<u64>,
        session_addr: address,
        /// The version that runs the network after this epoch change (`@ace`: this one).
        next_version: address,
    }

    struct State has key {
        epoch: u64,
        epoch_start_time_micros: u64,
        epoch_duration_micros: u64,
        cur_nodes: vector<address>,
        /// endpoints[i]: where cur_nodes[i] serves this epoch, as it registered with
        /// `epoch_change` (at genesis: the operator's list); none if it did not register.
        endpoints: vector<Option<String>>,
        /// epoch_keys[i]: cur_nodes[i]'s request-envelope key for this epoch, as it registered
        /// with `epoch_change`; none if it did not register (or at genesis).
        epoch_keys: vector<Option<EncryptionKey>>,
        secrets: vector<Secret>,
        /// The epoch change that set up the epoch (`@0x0`: genesis only): `cur_nodes` hold
        /// `secrets` under it and registered `endpoints` / `epoch_keys` with it.
        epoch_change: address,
        /// `epoch_change` of the previous epoch (buffer window; `@0x0`: none).
        previous_epoch_change: address,
        /// proposals[i]: cur_nodes[i]'s proposal in this epoch.
        proposals: vector<Option<ProposalState>>,
        epoch_change_info: Option<EpochChangeInfo>,
        /// The version this one handed over to; `@0x0` while this one runs the network.
        successor: address,
    }

    #[event]
    /// An epoch-change attempt FAILED: the network stays in epoch `epoch` with its committee and
    /// secrets, and may start a new attempt (a new session). `triggering_proposal_idx` is the
    /// dropped proposal slot, if any.
    struct EpochChangeAbandoned has drop, store {
        epoch: u64,
        session_addr: address,
        triggering_proposal_idx: Option<u64>,
    }

    fun init_module(version: &signer) {
        let signer_cap = resource_account::retrieve_resource_account_cap(version, @deployer);
        move_to(version, Version { signer_cap, deployer: @deployer });
    }

    fun version_signer(): signer {
        account::create_signer_with_capability(&Version[@ace].signer_cap)
    }

    /// True iff the core is initialized and points at this version.
    fun is_current(): bool {
        core::initialized() && core::current() == @ace
    }

    /// The version runs the network: the core points at it (`E_NOT_CURRENT`) and it is activated
    /// (`E_NOT_ACTIVE`). Only `touch` and `new_proposal` require it: they are what starts epoch
    /// changes and hands over. Sessions are inert objects and check nothing about the version.
    fun assert_live() {
        assert!(is_current(), error::invalid_state(E_NOT_CURRENT));
        assert!(exists<State>(@ace), error::invalid_state(E_NOT_ACTIVE));
    }

    /// Anyone: start this version from the core's handoff, once the core points at it. Runs
    /// once: `State` exists from then on.
    public entry fun activate() {
        assert!(is_current(), error::invalid_state(E_NOT_CURRENT));
        assert!(!exists<State>(@ace), error::already_exists(E_ALREADY_ACTIVE));
        let version = version_signer();
        let (epoch, start, duration, nodes, endpoints, ec, keys, previous, secrets) =
            handoff::unpack(handoff::from_bcs(core::handoff()));
        validate_handoff(&nodes, &endpoints, ec, &keys, duration, &secrets);
        let now = timestamp::now_microseconds();
        move_to(&version, State {
            epoch,
            epoch_start_time_micros: if (start < now) start else now,
            epoch_duration_micros: duration,
            proposals: empty_slots(nodes.length()),
            cur_nodes: nodes,
            endpoints,
            epoch_keys: keys,
            secrets,
            epoch_change: ec,
            previous_epoch_change: previous,
            epoch_change_info: option::none(),
            successor: @0x0,
        });
    }

    fun validate_handoff(
        nodes: &vector<address>, endpoints: &vector<Option<String>>, epoch_change: address,
        keys: &vector<Option<EncryptionKey>>, duration_micros: u64, secrets: &vector<Secret>,
    ) {
        validate_committee(nodes);
        let consistent = endpoints.length() == nodes.length() && keys.length() == nodes.length()
            && (secrets.is_empty() || epoch_change != @0x0);
        assert!(consistent, error::invalid_argument(E_INCONSISTENT_HANDOFF));
        assert!(duration_micros >= MIN_EPOCH_DURATION_SECS * 1_000_000, error::invalid_argument(E_EPOCH_TOO_SHORT));
        let ids = secrets.map_ref(|s| secret_usage::secret_keypair_id(s));
        assert_no_duplicates(&ids, E_DUPLICATE_SECRET);
    }

    /// Size in [4, 20] and no duplicates.
    fun validate_committee(nodes: &vector<address>) {
        let size_ok = pq_vss::committee_size_supported(nodes.length());
        assert!(size_ok, error::invalid_argument(E_COMMITTEE_SIZE_UNSUPPORTED));
        assert_no_duplicates(nodes, E_DUPLICATE_NODE);
    }

    fun assert_no_duplicates(v: &vector<address>, code: u64) {
        range(0, v.length()).for_each(|i| {
            range(i + 1, v.length()).for_each(|j| assert!(v[i] != v[j], error::invalid_argument(code)));
        });
    }

    fun empty_slots(n: u64): vector<Option<ProposalState>> {
        range(0, n).map(|_| option::none())
    }

    /// Anyone (nodes call it): advance the running epoch change and apply its end (module
    /// docs); otherwise start the epoch change of a passed proposal, or the scheduled resharing
    /// of an overdue epoch.
    public entry fun touch() {
        assert_live();
        let info = State[@ace].epoch_change_info;
        if (info.is_some()) {
            let info = info.destroy_some();
            epoch_change::touch(info.session_addr);
            if (epoch_change::completed(info.session_addr)) {
                finish_epoch_change(info);
            } else if (epoch_change::failed(info.session_addr)) {
                roll_back(info);
            }
        } else {
            touch_idle();
        }
    }

    fun touch_idle() {
        let state = &State[@ace];
        state.proposals.for_each_ref(|p: &Option<ProposalState>| {
            if (p.is_some()) voting::touch(p.borrow().voting_session);
        });
        let (found, idx) = state.proposals.find(|p: &Option<ProposalState>| {
            p.is_some() && voting::completed(p.borrow().voting_session)
        });
        if (found) {
            let p = *state.proposals[idx].borrow();
            let secrets = p.epoch_spec.secrets_to_retain().map(|kid| find_secret(&state.secrets, kid));
            start_epoch_change(
                option::some(idx), p.epoch_spec.version(), p.epoch_spec.nodes(),
                p.epoch_spec.epoch_duration_secs() * 1_000_000, secrets, p.epoch_spec.new_secrets(),
            );
        } else if (timestamp::now_microseconds() - state.epoch_start_time_micros >= state.epoch_duration_micros) {
            // Scheduled resharing: same committee, every current secret, no new one.
            let (nodes, duration, secrets) = (state.cur_nodes, state.epoch_duration_micros, state.secrets);
            start_epoch_change(option::none(), @ace, nodes, duration, secrets, vector[]);
        }
    }

    fun find_secret(secrets: &vector<Secret>, keypair_id: address): Secret {
        let (found, i) = secrets.find(|s| secret_usage::secret_keypair_id(s) == keypair_id);
        assert!(found, error::invalid_argument(E_UNKNOWN_SECRET));
        secrets[i]
    }

    fun start_epoch_change(
        triggering_proposal_idx: Option<u64>,
        next_version: address,
        nxt_nodes: vector<address>,
        nxt_epoch_duration_micros: u64,
        secrets_to_reshare: vector<Secret>,
        new_secrets: vector<SecretRequest>,
    ) {
        let (cur_nodes, epoch_change) = (State[@ace].cur_nodes, State[@ace].epoch_change);
        let session_addr = epoch_change::new_attempt(
            &version_signer(), cur_nodes, nxt_nodes, nxt_epoch_duration_micros, epoch_change,
            secrets_to_reshare, new_secrets,
        );
        let info = EpochChangeInfo { triggering_proposal_idx, session_addr, next_version };
        State[@ace].epoch_change_info = option::some(info);
    }

    /// DONE: start the new epoch, then hand over if the spec named another version.
    fun finish_epoch_change(info: EpochChangeInfo) {
        let session = info.session_addr;
        let (nodes, secrets, duration) = epoch_change::results(session);
        let (endpoints, epoch_keys) = epoch_change::registrations_of(session, &nodes);
        let state = &mut State[@ace];
        state.epoch += 1;
        state.epoch_start_time_micros = timestamp::now_microseconds();
        state.epoch_duration_micros = duration;
        state.proposals = empty_slots(nodes.length());
        state.cur_nodes = nodes;
        state.endpoints = endpoints;
        state.epoch_keys = epoch_keys;
        state.secrets = secrets;
        state.previous_epoch_change = state.epoch_change;
        state.epoch_change = session;
        state.epoch_change_info = option::none();
        if (info.next_version != @ace) hand_over(info.next_version);
    }

    /// Write the handoff of the current epoch and point the core at `next`. Every entry
    /// function of this version aborts from then on.
    fun hand_over(next: address) {
        let state = &mut State[@ace];
        state.successor = next;
        let handoff = handoff::new_v1(
            state.epoch, state.epoch_start_time_micros, state.epoch_duration_micros, state.cur_nodes,
            state.endpoints, state.epoch_change, state.epoch_keys, state.previous_epoch_change, state.secrets,
        );
        core::update(&version_signer(), next, handoff::to_bcs(&handoff));
    }

    /// FAILED: stay in the epoch, drop the triggering proposal, clear the epoch change.
    fun roll_back(info: EpochChangeInfo) {
        let state = &mut State[@ace];
        let EpochChangeInfo { triggering_proposal_idx, session_addr, next_version: _ } = info;
        if (triggering_proposal_idx.is_some()) {
            state.proposals[*triggering_proposal_idx.borrow()] = option::none();
        };
        state.epoch_change_info = option::none();
        event::emit(EpochChangeAbandoned { epoch: state.epoch, session_addr, triggering_proposal_idx });
    }

    /// A current node proposes `spec_bcs` (an `epoch_spec::EpochSpec`) for epoch
    /// `target_epoch` (must be the current one); the proposal counts as its vote. It passes with
    /// n - f votes of the current committee of n.
    public entry fun new_proposal(proposer: &signer, spec_bcs: vector<u8>, description: String, target_epoch: u64) {
        assert_live();
        let state = &mut State[@ace];
        let (is_node, idx) = state.cur_nodes.index_of(&address_of(proposer));
        assert!(is_node, error::permission_denied(E_NOT_A_CURRENT_NODE));
        assert!(state.epoch_change_info.is_none(), error::invalid_state(E_EPOCH_CHANGE_IN_PROGRESS));
        assert!(target_epoch == state.epoch, error::invalid_argument(E_STALE_PROPOSAL));
        assert!(string::length(&description) <= MAX_DESCRIPTION_BYTES, error::invalid_argument(E_DESCRIPTION_TOO_LONG));
        assert!(state.proposals[idx].is_none(), error::invalid_state(E_ALREADY_PROPOSED));
        let epoch_spec = epoch_spec::from_bcs(spec_bcs);
        validate_spec(state, &epoch_spec);
        let quorum = proposal_quorum(state.cur_nodes.length());
        let voting_session = voting::new_session(&version_signer(), state.cur_nodes, quorum);
        state.proposals[idx] = option::some(ProposalState { epoch_spec, description, target_epoch, voting_session });
        voting::vote(proposer, voting_session);
    }

    fun validate_spec(state: &State, es: &EpochSpec) {
        assert!(es.version() != @0x0, error::invalid_argument(E_INVALID_VERSION));
        let nodes = es.nodes();
        validate_committee(&nodes);
        let secs = es.epoch_duration_secs();
        assert!(secs >= MIN_EPOCH_DURATION_SECS, error::invalid_argument(E_EPOCH_TOO_SHORT));
        assert!(secs <= MAX_U64 / 1_000_000, error::invalid_argument(E_EPOCH_TOO_LONG));
        let retain = es.secrets_to_retain();
        assert_no_duplicates(&retain, E_DUPLICATE_SECRET);
        retain.for_each_ref(|kid| { find_secret(&state.secrets, *kid); });
    }

    /// f = floor((n-1)/3): the faulty nodes a committee of n tolerates.
    fun fault_bound(n: u64): u64 {
        if (n == 0) 0 else (n - 1) / 3
    }

    /// Votes a proposal needs: n - f of the current committee of n.
    fun proposal_quorum(n: u64): u64 {
        n - fault_bound(n)
    }

    #[view]
    /// The state snapshot (`network_view::StateView`). Aborts unless the version was activated.
    public fun state_view_bcs(): vector<u8> {
        assert!(exists<State>(@ace), error::invalid_state(E_NOT_ACTIVE));
        let s = &State[@ace];
        let nodes = range(0, s.cur_nodes.length()).map(|i| {
            network_view::node_view(s.cur_nodes[i], s.endpoints[i], s.epoch_keys[i])
        });
        let proposals = s.proposals.map_ref(|p: &Option<ProposalState>| {
            if (p.is_none()) option::none() else {
                let p = p.borrow();
                option::some(network_view::proposal_view(p.epoch_spec, p.description, p.target_epoch, p.voting_session))
            }
        });
        let info = if (s.epoch_change_info.is_none()) option::none() else {
            let i = s.epoch_change_info.borrow();
            option::some(network_view::epoch_change_view(i.triggering_proposal_idx, i.session_addr, i.next_version))
        };
        network_view::state_view_bcs(
            s.successor, s.epoch, s.epoch_start_time_micros, s.epoch_duration_micros, nodes, s.secrets,
            s.epoch_change, s.previous_epoch_change, proposals, info,
        )
    }

    #[view]
    /// Whether the version has been activated (it may have handed over since).
    public fun is_active(): bool {
        exists<State>(@ace)
    }

    #[view]
    /// The account that created this version's resource account.
    public fun deployer(): address {
        Version[@ace].deployer
    }

    #[test_only]
    /// Stand-in for publishing: the core (pointing at this version, not yet active) and the
    /// version's signer capability.
    public fun init_for_testing() {
        if (!core::initialized()) {
            core::initialize(&account::create_signer_for_test(@ace_core), @ace, vector[]);
        };
        let version = account::create_signer_for_test(@ace);
        move_to(&version, Version { signer_cap: account::create_test_signer_cap(@ace), deployer: @deployer });
    }

    #[test_only]
    /// (epoch, cur_nodes, secrets, epoch_change, previous_epoch_change, running attempt or `@0x0`).
    public fun state_for_testing(): (u64, vector<address>, vector<Secret>, address, address, address) {
        let s = &State[@ace];
        let running = if (s.epoch_change_info.is_some()) s.epoch_change_info.borrow().session_addr else @0x0;
        (s.epoch, s.cur_nodes, s.secrets, s.epoch_change, s.previous_epoch_change, running)
    }

    #[test_only]
    /// What cur_nodes[i] registered for this epoch: (endpoint, key).
    public fun registration_for_testing(i: u64): (Option<String>, Option<EncryptionKey>) {
        let s = &State[@ace];
        (s.endpoints[i], s.epoch_keys[i])
    }

    #[test_only]
    /// (voting session, proposal present) of slot `idx`.
    public fun proposal_for_testing(idx: u64): (address, bool) {
        let p = &State[@ace].proposals[idx];
        if (p.is_none()) (@0x0, false) else (p.borrow().voting_session, true)
    }

    #[test_only]
    public fun successor_for_testing(): address {
        State[@ace].successor
    }

    #[test_only]
    public fun quorum_for_testing(n: u64): u64 {
        proposal_quorum(n)
    }
}
