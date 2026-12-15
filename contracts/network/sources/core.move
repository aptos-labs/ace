// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// The fixed address for release selection. Publication is separate from activation.
/// A release vote commits to the address and the digest of its deployment manifest.
module ace::core {
    use ace::network;
    use aptos_framework::event;
    use aptos_framework::timestamp;
    use aptos_std::table::{Self, Table};
    use std::signer;

    const E_INVALID_RELEASE: u64 = 1;
    const E_NOT_COMMITTEE: u64 = 2;
    const E_STALE_PROPOSAL: u64 = 3;
    const E_ALREADY_VOTED: u64 = 4;
    const E_NO_QUORUM: u64 = 5;
    const E_EPOCH_CHANGE_IN_PROGRESS: u64 = 6;

    struct Release has copy, drop, store {
        addr: address,
        manifest_digest: vector<u8>,
    }

    struct Proposal has drop, store {
        id: u64,
        epoch: u64,
        base_release: u64,
        expires_at_micros: u64,
        candidate: Release,
        votes: vector<address>,
    }

    struct Governance has key {
        active: Release,
        /// Monotonic even if a former address is reactivated or the epoch has not changed.
        generation: u64,
        next_id: u64,
        proposals: Table<address, Proposal>,
    }

    #[event]
    struct ReleaseProposed has drop, store {
        proposer: address,
        id: u64,
        epoch: u64,
        base_release: u64,
        version_addr: address,
        manifest_digest: vector<u8>,
        expires_at_micros: u64,
    }

    #[event]
    struct ReleaseActivated has drop, store {
        epoch: u64,
        generation: u64,
        version_addr: address,
        manifest_digest: vector<u8>,
    }

    /// One-time bootstrap at the fixed address. Governed deployments publish the
    /// fixed packages and release packages with immutable upgrade policies.
    entry fun start_initial_epoch(
        ace: &signer,
        nodes: vector<address>,
        threshold: u64,
        resharing_interval_secs: u64,
        version_addr: address,
        manifest_digest: vector<u8>,
    ) {
        let active = release(version_addr, manifest_digest);
        network::start_release_governed_epoch(ace, nodes, threshold, resharing_interval_secs);
        move_to(ace, Governance {
            active, generation: 0, next_id: 0, proposals: table::new(),
        });
        event::emit(ReleaseActivated {
            epoch: 0, generation: 0, version_addr, manifest_digest,
        });
    }

    #[view]
    public fun active_version(): (u64, address) acquires Governance {
        let (epoch, _, _) = network::governance_state();
        (epoch, Governance[@ace].active.addr)
    }

    #[view]
    public fun active_release(): (u64, address, vector<u8>) acquires Governance {
        let governance = &Governance[@ace];
        (governance.generation, governance.active.addr, governance.active.manifest_digest)
    }

    entry fun propose_release(
        proposer: &signer,
        version_addr: address,
        manifest_digest: vector<u8>,
        expires_at_micros: u64,
    ) acquires Governance {
        let proposer = signer::address_of(proposer);
        let (epoch, nodes, _) = network::governance_state();
        assert!(nodes.contains(&proposer), E_NOT_COMMITTEE);
        assert!(timestamp::now_microseconds() < expires_at_micros, E_STALE_PROPOSAL);
        let candidate = release(version_addr, manifest_digest);
        let governance = &mut Governance[@ace];
        assert!(governance.active.addr != version_addr, E_INVALID_RELEASE);
        // A member may replace its own proposal. The new ID invalidates old approvals.
        let id = governance.next_id;
        governance.next_id += 1;
        let base_release = governance.generation;
        governance.proposals.upsert(proposer, Proposal {
            id, epoch, base_release, expires_at_micros, candidate, votes: vector[proposer],
        });
        event::emit(ReleaseProposed {
            proposer, id, epoch, base_release, version_addr, manifest_digest, expires_at_micros,
        });
    }

    entry fun approve_release(voter: &signer, proposer: address, id: u64) acquires Governance {
        let voter = signer::address_of(voter);
        let (epoch, nodes, _) = network::governance_state();
        assert!(nodes.contains(&voter), E_NOT_COMMITTEE);
        let governance = &mut Governance[@ace];
        assert!(governance.proposals.contains(proposer), E_STALE_PROPOSAL);
        let proposal = governance.proposals.borrow_mut(proposer);
        assert_current(proposal, id, epoch, governance.generation);
        assert!(!proposal.votes.contains(&voter), E_ALREADY_VOTED);
        proposal.votes.push_back(voter);
    }

    /// Any account may submit the switch after quorum. This reads only fixed state.
    entry fun activate_release(proposer: address, id: u64) acquires Governance {
        let (epoch, nodes, transitioning) = network::governance_state();
        assert!(!transitioning, E_EPOCH_CHANGE_IN_PROGRESS);
        let governance = &mut Governance[@ace];
        assert!(governance.proposals.contains(proposer), E_STALE_PROPOSAL);
        let proposal = governance.proposals.borrow(proposer);
        assert_current(proposal, id, epoch, governance.generation);
        assert!(proposal.votes.length() >= network::governance_quorum(nodes.length()), E_NO_QUORUM);
        let candidate = governance.proposals.remove(proposer).candidate;
        governance.active = candidate;
        governance.generation += 1;
        event::emit(ReleaseActivated {
            epoch,
            generation: governance.generation,
            version_addr: candidate.addr,
            manifest_digest: candidate.manifest_digest,
        });
    }

    /// The ID protects a newer proposal from delayed cleanup of a prior one.
    entry fun clear_stale_release(proposer: address, id: u64) acquires Governance {
        let (epoch, _, _) = network::governance_state();
        let governance = &mut Governance[@ace];
        let proposal = governance.proposals.borrow(proposer);
        assert!(proposal.id == id && !is_current(proposal, epoch, governance.generation), E_STALE_PROPOSAL);
        governance.proposals.remove(proposer);
    }

    #[view]
    public fun proposal_id(proposer: address): u64 acquires Governance {
        Governance[@ace].proposals.borrow(proposer).id
    }

    fun release(addr: address, manifest_digest: vector<u8>): Release {
        assert!(addr != @0x0 && addr != @ace && manifest_digest.length() == 32, E_INVALID_RELEASE);
        Release { addr, manifest_digest }
    }

    fun is_current(proposal: &Proposal, epoch: u64, generation: u64): bool {
        proposal.epoch == epoch && proposal.base_release == generation
            && timestamp::now_microseconds() < proposal.expires_at_micros
    }

    fun assert_current(proposal: &Proposal, id: u64, epoch: u64, generation: u64) {
        assert!(proposal.id == id && is_current(proposal, epoch, generation), E_STALE_PROPOSAL);
    }
}
