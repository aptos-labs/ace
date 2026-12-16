// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// The network's state snapshot, `ace::network::state_view_bcs`: one BCS value with everything
/// nodes, SDKs and the CLI read in one call (docs/auditor/wire-formats.md §12.3).
module ace::network_view {
    use std::bcs;
    use std::option::{Self, Option};
    use std::string::String;
    use ace::epoch_change;
    use ace::epoch_spec::EpochSpec;
    use ace::pke::EncryptionKey;
    use ace::pq_share_key;
    use ace::secret_usage::Secret;
    use ace::voting;
    use ace::worker_config;

    struct NodeView has drop {
        addr: address,
        endpoint: String,
        /// The node's key registered for the epoch change that set up the epoch: its
        /// request-envelope key. None if it has none (or the epoch has no epoch change).
        epoch_key: Option<EncryptionKey>,
    }

    struct ProposalView has drop {
        epoch_spec: EpochSpec,
        description: String,
        target_epoch: u64,
        voting_session: address,
        /// votes[i]: the current committee's node i voted for it.
        votes: vector<bool>,
        /// Enough votes to pass (the next `touch` starts its epoch change).
        voting_passed: bool,
    }

    struct EpochChangeView has drop {
        triggering_proposal_idx: Option<u64>,
        session_addr: address,
        nxt_nodes: vector<address>,
        /// The version that runs the network after this epoch change.
        next_version: address,
        /// `epoch_change::requires_pq_keys`: the attempt needs epoch keys.
        requires_pq_keys: bool,
        /// The attempt FAILED (final; the next `touch` rolls back).
        failed: bool,
    }

    struct StateView has drop {
        /// This version's address.
        version: address,
        /// The version this one handed over to; `@0x0` while this one runs the network.
        successor: address,
        epoch: u64,
        epoch_start_time_micros: u64,
        epoch_duration_micros: u64,
        /// The committee, in order.
        nodes: vector<NodeView>,
        secrets: vector<Secret>,
        /// The epoch change that set up the epoch (`@0x0`: none).
        epoch_change: address,
        /// `epoch_change` of the previous epoch (`@0x0`: none).
        previous_epoch_change: address,
        /// proposals[i]: node i's proposal in this epoch.
        proposals: vector<Option<ProposalView>>,
        epoch_change_info: Option<EpochChangeView>,
    }

    public(package) fun node_view(addr: address, epoch_change: address): NodeView {
        let epoch_key = if (epoch_change == @0x0) option::none() else pq_share_key::find_key(addr, epoch_change);
        NodeView { addr, endpoint: worker_config::get_endpoint(addr), epoch_key }
    }

    public(package) fun proposal_view(
        epoch_spec: EpochSpec, description: String, target_epoch: u64, voting_session: address,
    ): ProposalView {
        let (votes, threshold) = voting::session_votes_and_threshold(voting_session);
        let voting_passed = votes.filter(|v| *v).length() >= threshold;
        ProposalView { epoch_spec, description, target_epoch, voting_session, votes, voting_passed }
    }

    public(package) fun epoch_change_view(
        triggering_proposal_idx: Option<u64>, session_addr: address, next_version: address,
    ): EpochChangeView {
        EpochChangeView {
            triggering_proposal_idx,
            session_addr,
            nxt_nodes: epoch_change::nxt_nodes(session_addr),
            next_version,
            requires_pq_keys: epoch_change::requires_pq_keys(session_addr),
            failed: epoch_change::failed(session_addr),
        }
    }

    public(package) fun state_view_bcs(
        successor: address,
        epoch: u64,
        epoch_start_time_micros: u64,
        epoch_duration_micros: u64,
        nodes: vector<NodeView>,
        secrets: vector<Secret>,
        epoch_change: address,
        previous_epoch_change: address,
        proposals: vector<Option<ProposalView>>,
        epoch_change_info: Option<EpochChangeView>,
    ): vector<u8> {
        bcs::to_bytes(&StateView {
            version: @ace, successor, epoch, epoch_start_time_micros, epoch_duration_micros, nodes,
            secrets, epoch_change, previous_epoch_change, proposals, epoch_change_info,
        })
    }
}
