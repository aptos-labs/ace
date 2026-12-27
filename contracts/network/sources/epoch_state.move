// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// The current epoch of one version, and the version's signer: the state `ace::network` and
/// `ace::epoch_change` share (docs/auditor/protocols.md §2 and §3). It is a module of its own so
/// that an epoch-change session can read the current epoch when it is created and apply its result
/// when it ends, while `network` (proposals, voting, activation, views) sits above both.
///
/// A version is published at a resource account; this package is published last, and
/// `init_module` takes the account's signer capability (which zeroes the account's key), so only
/// this code can sign for the version from then on.
module ace::epoch_state {
    use std::error;
    use std::option::{Self, Option};
    use std::string::String;
    use std::vector::range;
    use aptos_framework::account::{Self, SignerCapability};
    use aptos_framework::event;
    use aptos_framework::resource_account;
    use aptos_framework::timestamp;
    use ace::epoch_spec::EpochSpec;
    use ace::handoff;
    use ace::pke::EncryptionKey;
    use ace::secret_usage::Secret;
    use ace_core::core;

    /// The core does not point at this version: not yet, or it handed over.
    const E_NOT_CURRENT: u64 = 1;
    /// The version has not been activated.
    const E_NOT_ACTIVE: u64 = 2;
    /// A state change that needs a running epoch change found none for this session.
    const E_NO_SUCH_EPOCH_CHANGE: u64 = 3;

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
        /// endpoints[i]: where cur_nodes[i] serves this epoch, as its account registered it when the
        /// epoch was set up (at genesis: the operator's list); none if it registered none.
        endpoints: vector<Option<String>>,
        /// epoch_keys[i]: cur_nodes[i]'s request-envelope key for this epoch, as it registered
        /// with `epoch_change`; none if it did not register (or at genesis).
        epoch_keys: vector<Option<EncryptionKey>>,
        secrets: vector<Secret>,
        /// The epoch change that set up the epoch (`@0x0`: genesis only): `cur_nodes` hold
        /// `secrets` under it and registered `epoch_keys` with it.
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

    // ── The version ──────────────────────────────────────────────────────────

    public(package) fun version_signer(): signer {
        account::create_signer_with_capability(&Version[@ace].signer_cap)
    }

    public(package) fun deployer(): address {
        Version[@ace].deployer
    }

    /// True iff the core is initialized and points at this version.
    public(package) fun is_current(): bool {
        core::initialized() && core::current() == @ace
    }

    public(package) fun is_activated(): bool {
        exists<State>(@ace)
    }

    /// The version runs the network: the core points at it and it is activated.
    public(package) fun assert_live() {
        assert!(is_current(), error::invalid_state(E_NOT_CURRENT));
        assert!(is_activated(), error::invalid_state(E_NOT_ACTIVE));
    }

    // ── Reading the epoch ────────────────────────────────────────────────────

    public(package) fun epoch(): u64 { State[@ace].epoch }
    public(package) fun epoch_start_time_micros(): u64 { State[@ace].epoch_start_time_micros }
    public(package) fun epoch_duration_micros(): u64 { State[@ace].epoch_duration_micros }
    public(package) fun cur_nodes(): vector<address> { State[@ace].cur_nodes }
    public(package) fun endpoints(): vector<Option<String>> { State[@ace].endpoints }
    public(package) fun epoch_keys(): vector<Option<EncryptionKey>> { State[@ace].epoch_keys }
    public(package) fun secrets(): vector<Secret> { State[@ace].secrets }
    public(package) fun epoch_change(): address { State[@ace].epoch_change }
    public(package) fun previous_epoch_change(): address { State[@ace].previous_epoch_change }
    public(package) fun successor(): address { State[@ace].successor }
    public(package) fun proposals(): vector<Option<ProposalState>> { State[@ace].proposals }
    public(package) fun info(): Option<EpochChangeInfo> { State[@ace].epoch_change_info }

    public(package) fun proposal_spec(p: &ProposalState): EpochSpec { p.epoch_spec }
    public(package) fun proposal_description(p: &ProposalState): String { p.description }
    public(package) fun proposal_target_epoch(p: &ProposalState): u64 { p.target_epoch }
    public(package) fun proposal_voting_session(p: &ProposalState): address { p.voting_session }

    public(package) fun info_triggering_proposal_idx(i: &EpochChangeInfo): Option<u64> { i.triggering_proposal_idx }
    public(package) fun info_session(i: &EpochChangeInfo): address { i.session_addr }
    public(package) fun info_next_version(i: &EpochChangeInfo): address { i.next_version }

    // ── Changing it ──────────────────────────────────────────────────────────

    /// Start the version from a handoff (once). Every slot has no proposal.
    public(package) fun activate(
        epoch: u64, start: u64, duration: u64, nodes: vector<address>, endpoints: vector<Option<String>>,
        keys: vector<Option<EncryptionKey>>, secrets: vector<Secret>, epoch_change: address, previous: address,
    ) {
        let now = timestamp::now_microseconds();
        move_to(&version_signer(), State {
            epoch,
            epoch_start_time_micros: if (start < now) start else now,
            epoch_duration_micros: duration,
            proposals: empty_slots(nodes.length()),
            cur_nodes: nodes,
            endpoints,
            epoch_keys: keys,
            secrets,
            epoch_change,
            previous_epoch_change: previous,
            epoch_change_info: option::none(),
            successor: @0x0,
        });
    }

    fun empty_slots(n: u64): vector<Option<ProposalState>> {
        range(0, n).map(|_| option::none())
    }

    public(package) fun new_proposal_state(epoch_spec: EpochSpec, description: String, target_epoch: u64, voting_session: address): ProposalState {
        ProposalState { epoch_spec, description, target_epoch, voting_session }
    }

    public(package) fun set_proposal(idx: u64, p: ProposalState) {
        State[@ace].proposals[idx] = option::some(p);
    }

    /// The epoch change `session_addr` started: `next_version` runs the network after it.
    public(package) fun begin_epoch_change(triggering_proposal_idx: Option<u64>, session_addr: address, next_version: address) {
        State[@ace].epoch_change_info = option::some(EpochChangeInfo { triggering_proposal_idx, session_addr, next_version });
    }

    /// The epoch change `session_addr` is DONE with this result: start the new epoch, then hand over
    /// if it named another version. Does nothing for a session that is not the running one.
    public(package) fun finish_epoch_change(
        session_addr: address, nodes: vector<address>, endpoints: vector<Option<String>>,
        keys: vector<Option<EncryptionKey>>, secrets: vector<Secret>, duration: u64,
    ) {
        let state = &mut State[@ace];
        let running = state.epoch_change_info.is_some() && state.epoch_change_info.borrow().session_addr == session_addr;
        if (!running) return;
        let next_version = state.epoch_change_info.borrow().next_version;
        state.epoch += 1;
        state.epoch_start_time_micros = timestamp::now_microseconds();
        state.epoch_duration_micros = duration;
        state.proposals = empty_slots(nodes.length());
        state.cur_nodes = nodes;
        state.endpoints = endpoints;
        state.epoch_keys = keys;
        state.secrets = secrets;
        state.previous_epoch_change = state.epoch_change;
        state.epoch_change = session_addr;
        state.epoch_change_info = option::none();
        if (next_version != @ace) hand_over(next_version);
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

    /// The epoch change `session_addr` FAILED: stay in the epoch, drop the triggering proposal and
    /// clear the epoch change. Does nothing for a session that is not the running one.
    public(package) fun roll_back(session_addr: address) {
        let state = &mut State[@ace];
        if (state.epoch_change_info.is_none() || state.epoch_change_info.borrow().session_addr != session_addr) return;
        let info = state.epoch_change_info.extract();
        if (info.triggering_proposal_idx.is_some()) {
            state.proposals[*info.triggering_proposal_idx.borrow()] = option::none();
        };
        event::emit(EpochChangeAbandoned {
            epoch: state.epoch, session_addr, triggering_proposal_idx: info.triggering_proposal_idx,
        });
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
    /// An activated version in epoch `epoch` whose committee is `cur_nodes` and whose `secrets`
    /// they hold under `epoch_change`; replaces any earlier state (for tests of epoch changes that
    /// start from arbitrary epochs).
    public fun set_for_testing(cur_nodes: vector<address>, epoch_change: address, secrets: vector<Secret>) {
        if (!exists<Version>(@ace)) init_for_testing();
        if (exists<State>(@ace)) {
            let State {
                epoch: _, epoch_start_time_micros: _, epoch_duration_micros: _, cur_nodes: _, endpoints: _,
                epoch_keys: _, secrets: _, epoch_change: _, previous_epoch_change: _, proposals: _,
                epoch_change_info: _, successor: _,
            } = move_from<State>(@ace);
        };
        let n = cur_nodes.length();
        move_to(&version_signer(), State {
            epoch: 0,
            epoch_start_time_micros: timestamp::now_microseconds(),
            epoch_duration_micros: 60_000_000,
            proposals: empty_slots(n),
            cur_nodes,
            endpoints: range(0, n).map(|_| option::none()),
            epoch_keys: range(0, n).map(|_| option::none()),
            secrets,
            epoch_change,
            previous_epoch_change: @0x0,
            epoch_change_info: option::none(),
            successor: @0x0,
        });
    }
}
