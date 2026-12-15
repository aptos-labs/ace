// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Independent committee governance for an active release address. Assembly of
/// the release, protocol execution, and client routing happen outside this module.
module ace_core::core {
    use aptos_framework::event;
    use aptos_framework::timestamp;
    use aptos_std::table::{Self, Table};
    use std::signer;

    const E_INVALID_RELEASE: u64 = 1;
    const E_NOT_COMMITTEE: u64 = 2;
    const E_STALE_PROPOSAL: u64 = 3;
    const E_ALREADY_VOTED: u64 = 4;
    const E_NO_QUORUM: u64 = 5;
    const E_INVALID_COMMITTEE: u64 = 6;
    const E_WRONG_INITIALIZER: u64 = 7;

    struct Release has copy, drop, store {
        addr: address,
        manifest_digest: vector<u8>,
    }

    enum Action has copy, drop, store {
        ActivateRelease { candidate: Release },
        ReplaceCommittee { members: vector<address> },
    }

    struct Proposal has drop, store {
        id: u64,
        committee_epoch: u64,
        release_generation: u64,
        expires_at_micros: u64,
        action: Action,
        votes: vector<address>,
    }

    struct Governance has key {
        committee: vector<address>,
        committee_epoch: u64,
        active: Release,
        release_generation: u64,
        next_id: u64,
        proposals: Table<address, Proposal>,
    }

    #[event]
    struct ProposalCreated has drop, store {
        proposer: address,
        id: u64,
        committee_epoch: u64,
        release_generation: u64,
        expires_at_micros: u64,
        action: Action,
    }

    #[event]
    struct ReleaseActivated has drop, store {
        committee_epoch: u64,
        release_generation: u64,
        version_addr: address,
        manifest_digest: vector<u8>,
    }

    #[event]
    struct CommitteeReplaced has drop, store {
        committee_epoch: u64,
        members: vector<address>,
    }

    /// Initializes the immutable deployment once, using its publisher signer.
    entry fun initialize(
        publisher: &signer, members: vector<address>, version_addr: address,
        manifest_digest: vector<u8>,
    ) {
        assert!(signer::address_of(publisher) == @ace_core, E_WRONG_INITIALIZER);
        validate_committee(&members);
        let active = release(version_addr, manifest_digest);
        move_to(publisher, Governance {
            committee: members,
            committee_epoch: 0,
            active,
            release_generation: 0,
            next_id: 0,
            proposals: table::new(),
        });
        event::emit(CommitteeReplaced { committee_epoch: 0, members });
        event::emit(ReleaseActivated {
            committee_epoch: 0, release_generation: 0, version_addr, manifest_digest,
        });
    }

    #[view]
    public fun active_version(): address acquires Governance {
        Governance[@ace_core].active.addr
    }

    #[view]
    public fun active_release(): (u64, address, vector<u8>) acquires Governance {
        let governance = &Governance[@ace_core];
        (governance.release_generation, governance.active.addr, governance.active.manifest_digest)
    }

    // The committee epoch changes when Core's voters change.
    #[view]
    public fun committee(): (u64, vector<address>) acquires Governance {
        let governance = &Governance[@ace_core];
        (governance.committee_epoch, governance.committee)
    }

    entry fun propose_release(
        proposer: &signer, version_addr: address, manifest_digest: vector<u8>,
        expires_at_micros: u64,
    ) acquires Governance {
        assert!(Governance[@ace_core].active.addr != version_addr, E_INVALID_RELEASE);
        let candidate = release(version_addr, manifest_digest);
        propose(proposer, Action::ActivateRelease { candidate }, expires_at_micros);
    }

    entry fun propose_committee(
        proposer: &signer, members: vector<address>, expires_at_micros: u64,
    ) acquires Governance {
        validate_committee(&members);
        assert!(Governance[@ace_core].committee != members, E_INVALID_COMMITTEE);
        propose(proposer, Action::ReplaceCommittee { members }, expires_at_micros);
    }

    fun propose(proposer: &signer, action: Action, expires_at_micros: u64) acquires Governance {
        let proposer = signer::address_of(proposer);
        let governance = &mut Governance[@ace_core];
        assert!(governance.committee.contains(&proposer), E_NOT_COMMITTEE);
        assert!(timestamp::now_microseconds() < expires_at_micros, E_STALE_PROPOSAL);
        // Replacing a member's proposal assigns a new ID and discards its old votes.
        let id = governance.next_id;
        governance.next_id += 1;
        let committee_epoch = governance.committee_epoch;
        let release_generation = governance.release_generation;
        governance.proposals.upsert(proposer, Proposal {
            id, committee_epoch, release_generation, expires_at_micros, action, votes: vector[proposer],
        });
        event::emit(ProposalCreated {
            proposer, id, committee_epoch, release_generation, expires_at_micros, action,
        });
    }

    entry fun approve_proposal(voter: &signer, proposer: address, id: u64) acquires Governance {
        let voter = signer::address_of(voter);
        let governance = &mut Governance[@ace_core];
        assert!(governance.committee.contains(&voter), E_NOT_COMMITTEE);
        assert!(governance.proposals.contains(proposer), E_STALE_PROPOSAL);
        let proposal = governance.proposals.borrow_mut(proposer);
        assert!(proposal.id == id && is_current(proposal, governance.committee_epoch,
            governance.release_generation), E_STALE_PROPOSAL);
        assert!(!proposal.votes.contains(&voter), E_ALREADY_VOTED);
        proposal.votes.push_back(voter);
    }

    /// Anyone may execute a proposal after the current committee reaches quorum.
    entry fun execute_proposal(proposer: address, id: u64) acquires Governance {
        let governance = &mut Governance[@ace_core];
        assert!(governance.proposals.contains(proposer), E_STALE_PROPOSAL);
        let proposal = governance.proposals.borrow(proposer);
        assert!(proposal.id == id && is_current(proposal, governance.committee_epoch,
            governance.release_generation), E_STALE_PROPOSAL);
        let n = governance.committee.length();
        let quorum = n - (n - 1) / 3;
        assert!(proposal.votes.length() >= quorum, E_NO_QUORUM);

        match (governance.proposals.remove(proposer).action) {
            Action::ActivateRelease { candidate } => {
                governance.active = candidate;
                governance.release_generation += 1;
                event::emit(ReleaseActivated {
                    committee_epoch: governance.committee_epoch,
                    release_generation: governance.release_generation,
                    version_addr: candidate.addr,
                    manifest_digest: candidate.manifest_digest,
                });
            },
            Action::ReplaceCommittee { members } => {
                governance.committee = members;
                governance.committee_epoch += 1;
                event::emit(CommitteeReplaced { committee_epoch: governance.committee_epoch, members });
            },
        };
    }

    entry fun clear_stale_proposal(proposer: address, id: u64) acquires Governance {
        let governance = &mut Governance[@ace_core];
        assert!(governance.proposals.contains(proposer), E_STALE_PROPOSAL);
        let proposal = governance.proposals.borrow(proposer);
        assert!(proposal.id == id && !is_current(proposal, governance.committee_epoch,
            governance.release_generation), E_STALE_PROPOSAL);
        governance.proposals.remove(proposer);
    }

    #[view]
    public fun proposal_id(proposer: address): u64 acquires Governance {
        Governance[@ace_core].proposals.borrow(proposer).id
    }

    fun release(addr: address, manifest_digest: vector<u8>): Release {
        assert!(addr != @0x0 && addr != @ace_core && manifest_digest.length() == 32, E_INVALID_RELEASE);
        Release { addr, manifest_digest }
    }

    fun validate_committee(members: &vector<address>) {
        assert!(!members.is_empty(), E_INVALID_COMMITTEE);
        let seen = vector[];
        members.for_each_ref(|member| {
            assert!(*member != @0x0 && !seen.contains(member), E_INVALID_COMMITTEE);
            seen.push_back(*member);
        });
    }

    fun is_current(proposal: &Proposal, committee_epoch: u64, release_generation: u64): bool {
        proposal.committee_epoch == committee_epoch
            && proposal.release_generation == release_generation
            && timestamp::now_microseconds() < proposal.expires_at_micros
    }
}
