// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// The network: committee, secrets, proposals and epoch changes of one version
/// (docs/auditor/protocols.md §2 and §3).
///
/// A version is published at a resource account; `ace::epoch_state` takes the account's signer
/// capability in its `init_module` (which zeroes the account's key), so only this package can sign
/// for the version from then on. The version starts with `activate`, from the handoff in
/// `ace_core::core` (written by the operator at genesis, or by the predecessor version). It runs the
/// network while the core points at it.
///
/// Epochs: a current node proposes an `epoch_spec::EpochSpec` (its proposal is its vote); it
/// passes with n - f votes of the current committee of n, f = floor((n-1)/3). `touch` then
/// starts an epoch change (`ace::epoch_change`) from the current committee to `nodes`, resharing
/// `secrets_to_retain` and creating `new_secrets`. Without a passed proposal, an epoch older than
/// its duration is reshared as is (same committee, every secret). `touch` also advances the
/// running epoch change, which applies its own end to the state (`ace::epoch_state`):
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
    use aptos_framework::timestamp;
    use ace::epoch_change;
    use ace::epoch_spec::{Self, EpochSpec};
    use ace::epoch_state::{Self, ProposalState};
    use ace::handoff;
    use ace::network_view;
    use ace::pke::EncryptionKey;
    use ace::pq_vss;
    use ace::secret_usage::{Self, Secret};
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

    /// The version runs the network: the core points at it (`E_NOT_CURRENT`) and it is activated
    /// (`E_NOT_ACTIVE`). Only `touch` and `new_proposal` require it: they are what starts epoch
    /// changes and hands over. Sessions are inert objects and check nothing about the version.
    fun assert_live() {
        assert!(epoch_state::is_current(), error::invalid_state(E_NOT_CURRENT));
        assert!(epoch_state::is_activated(), error::invalid_state(E_NOT_ACTIVE));
    }

    /// Anyone: start this version from the core's handoff, once the core points at it. Runs
    /// once: the state exists from then on.
    public entry fun activate() {
        assert!(epoch_state::is_current(), error::invalid_state(E_NOT_CURRENT));
        assert!(!epoch_state::is_activated(), error::already_exists(E_ALREADY_ACTIVE));
        let (epoch, start, duration, nodes, endpoints, ec, keys, previous, secrets) =
            handoff::unpack(handoff::from_bcs(core::handoff()));
        validate_handoff(&nodes, &endpoints, ec, &keys, duration, &secrets);
        epoch_state::activate(epoch, start, duration, nodes, endpoints, keys, secrets, ec, previous);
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

    /// Anyone (nodes call it): advance the running epoch change, which applies its own end (module
    /// docs); otherwise start the epoch change of a passed proposal, or the scheduled resharing
    /// of an overdue epoch.
    public entry fun touch() {
        assert_live();
        let info = epoch_state::info();
        if (info.is_some()) {
            epoch_change::touch(epoch_state::info_session(info.borrow()));
        } else {
            touch_idle();
        }
    }

    fun touch_idle() {
        let proposals = epoch_state::proposals();
        proposals.for_each_ref(|p: &Option<ProposalState>| {
            if (p.is_some()) voting::touch(epoch_state::proposal_voting_session(p.borrow()));
        });
        let (found, idx) = proposals.find(|p: &Option<ProposalState>| {
            p.is_some() && voting::completed(epoch_state::proposal_voting_session(p.borrow()))
        });
        if (found) {
            let es = epoch_state::proposal_spec(proposals[idx].borrow());
            let current = epoch_state::secrets();
            let secrets = es.secrets_to_retain().map(|kid| find_secret(&current, kid));
            epoch_change::new_attempt(
                option::some(idx), es.version(), es.nodes(), es.epoch_duration_secs() * 1_000_000, secrets,
                es.new_secrets(),
            );
        } else if (timestamp::now_microseconds() - epoch_state::epoch_start_time_micros() >= epoch_state::epoch_duration_micros()) {
            // Scheduled resharing: same committee, every current secret, no new one.
            epoch_change::new_attempt(
                option::none(), @ace, epoch_state::cur_nodes(), epoch_state::epoch_duration_micros(),
                epoch_state::secrets(), vector[],
            );
        }
    }

    fun find_secret(secrets: &vector<Secret>, keypair_id: address): Secret {
        let (found, i) = secrets.find(|s| secret_usage::secret_keypair_id(s) == keypair_id);
        assert!(found, error::invalid_argument(E_UNKNOWN_SECRET));
        secrets[i]
    }

    /// A current node proposes `spec_bcs` (an `epoch_spec::EpochSpec`) for epoch
    /// `target_epoch` (must be the current one); the proposal counts as its vote. It passes with
    /// n - f votes of the current committee of n.
    public entry fun new_proposal(proposer: &signer, spec_bcs: vector<u8>, description: String, target_epoch: u64) {
        assert_live();
        let nodes = epoch_state::cur_nodes();
        let (is_node, idx) = nodes.index_of(&address_of(proposer));
        assert!(is_node, error::permission_denied(E_NOT_A_CURRENT_NODE));
        assert!(epoch_state::info().is_none(), error::invalid_state(E_EPOCH_CHANGE_IN_PROGRESS));
        assert!(target_epoch == epoch_state::epoch(), error::invalid_argument(E_STALE_PROPOSAL));
        assert!(string::length(&description) <= MAX_DESCRIPTION_BYTES, error::invalid_argument(E_DESCRIPTION_TOO_LONG));
        assert!(epoch_state::proposals()[idx].is_none(), error::invalid_state(E_ALREADY_PROPOSED));
        let epoch_spec = epoch_spec::from_bcs(spec_bcs);
        validate_spec(&epoch_spec);
        let quorum = proposal_quorum(nodes.length());
        let voting_session = voting::new_session(&epoch_state::version_signer(), nodes, quorum);
        epoch_state::set_proposal(idx, epoch_state::new_proposal_state(epoch_spec, description, target_epoch, voting_session));
        voting::vote(proposer, voting_session);
    }

    fun validate_spec(es: &EpochSpec) {
        assert!(es.version() != @0x0, error::invalid_argument(E_INVALID_VERSION));
        let nodes = es.nodes();
        validate_committee(&nodes);
        let secs = es.epoch_duration_secs();
        assert!(secs >= MIN_EPOCH_DURATION_SECS, error::invalid_argument(E_EPOCH_TOO_SHORT));
        assert!(secs <= MAX_U64 / 1_000_000, error::invalid_argument(E_EPOCH_TOO_LONG));
        let retain = es.secrets_to_retain();
        assert_no_duplicates(&retain, E_DUPLICATE_SECRET);
        let current = epoch_state::secrets();
        retain.for_each_ref(|kid| { find_secret(&current, *kid); });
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
        assert!(epoch_state::is_activated(), error::invalid_state(E_NOT_ACTIVE));
        let (nodes_addr, endpoints, keys) = (epoch_state::cur_nodes(), epoch_state::endpoints(), epoch_state::epoch_keys());
        let nodes = range(0, nodes_addr.length()).map(|i| network_view::node_view(nodes_addr[i], endpoints[i], keys[i]));
        let proposals = epoch_state::proposals().map_ref(|p: &Option<ProposalState>| {
            if (p.is_none()) option::none() else {
                let p = p.borrow();
                option::some(network_view::proposal_view(
                    epoch_state::proposal_spec(p), epoch_state::proposal_description(p),
                    epoch_state::proposal_target_epoch(p), epoch_state::proposal_voting_session(p),
                ))
            }
        });
        let info = epoch_state::info();
        let info = if (info.is_none()) option::none() else {
            let i = info.borrow();
            option::some(network_view::epoch_change_view(
                epoch_state::info_triggering_proposal_idx(i), epoch_state::info_session(i), epoch_state::info_next_version(i),
            ))
        };
        network_view::state_view_bcs(
            epoch_state::successor(), epoch_state::epoch(), epoch_state::epoch_start_time_micros(),
            epoch_state::epoch_duration_micros(), nodes, epoch_state::secrets(), epoch_state::epoch_change(),
            epoch_state::previous_epoch_change(), proposals, info,
        )
    }

    #[view]
    /// Whether the version has been activated (it may have handed over since).
    public fun is_active(): bool {
        epoch_state::is_activated()
    }

    #[view]
    /// The account that created this version's resource account.
    public fun deployer(): address {
        epoch_state::deployer()
    }

    #[test_only]
    /// Stand-in for publishing: the core (pointing at this version, not yet active) and the
    /// version's signer capability.
    public fun init_for_testing() {
        epoch_state::init_for_testing();
    }

    #[test_only]
    /// (epoch, cur_nodes, secrets, epoch_change, previous_epoch_change, running attempt or `@0x0`).
    public fun state_for_testing(): (u64, vector<address>, vector<Secret>, address, address, address) {
        let info = epoch_state::info();
        let running = if (info.is_some()) epoch_state::info_session(info.borrow()) else @0x0;
        (
            epoch_state::epoch(), epoch_state::cur_nodes(), epoch_state::secrets(), epoch_state::epoch_change(),
            epoch_state::previous_epoch_change(), running,
        )
    }

    #[test_only]
    /// What cur_nodes[i] registered for this epoch: (endpoint, key).
    public fun registration_for_testing(i: u64): (Option<String>, Option<EncryptionKey>) {
        (epoch_state::endpoints()[i], epoch_state::epoch_keys()[i])
    }

    #[test_only]
    /// (voting session, proposal present) of slot `idx`.
    public fun proposal_for_testing(idx: u64): (address, bool) {
        let proposals = epoch_state::proposals();
        let p = &proposals[idx];
        if (p.is_none()) (@0x0, false) else (epoch_state::proposal_voting_session(p.borrow()), true)
    }

    #[test_only]
    public fun successor_for_testing(): address {
        epoch_state::successor()
    }

    #[test_only]
    public fun quorum_for_testing(n: u64): u64 {
        proposal_quorum(n)
    }
}
