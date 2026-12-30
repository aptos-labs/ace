// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Reconstruction of a masked secret among a set of holders (docs/auditor/protocols.md §6.4).
///
/// `holders` (n of them, threshold t = f + 1, f = floor((n-1)/3)) hold shares, at the same
/// evaluation points, of every sharing in `sources`: sessions of `pq_dkg`, `pq_dkr` (the share
/// the session produced) and dual `pq_vss` (the shares of its old segment). Each holder adds up
/// its shares in `sources` into one aggregate share, pulls the aggregate shares of the other
/// holders, error-corrects them (any t + f of n suffice) into the value the sum shares, and votes
/// for the hash of that value. The chain only counts votes: the first hash with f + 1 votes (so at
/// least one honest voter; every honest voter reconstructs the same value) is the result, and the
/// value itself is public from then on: any holder that voted for the hash serves it to whoever
/// asks, and the asker checks it against the hash on chain.
///
/// FAIL if no hash gets f + 1 votes before the deadline (`VOTING_WINDOW_MICROS` after creation).
/// The chain never sees a share or the value.
module ace::pq_recon {
    use std::bcs;
    use std::error;
    use std::option::Option;
    use aptos_framework::event;
    use aptos_framework::object;
    use aptos_framework::timestamp;
    use ace::pq_vss::{Self, HolderInfo};

    const E_WRONG_STATE: u64 = 1;
    const E_NOT_A_HOLDER: u64 = 2;
    const E_ALREADY_VOTED: u64 = 3;
    const E_INVALID_HASH: u64 = 4;
    const E_VOTING_CLOSED: u64 = 5;
    /// `infos` does not have one entry per holder.
    const E_INVALID_HOLDER_INFOS: u64 = 6;
    const E_NO_SOURCES: u64 = 7;
    const E_NOT_COMPLETED: u64 = 8;

    const STATE__ACTIVE: u8 = 0;
    const STATE__DONE: u8 = 1;
    const STATE__FAIL: u8 = 2;

    const HASH_BYTES: u64 = 32;
    /// Five minutes for discovery, pulls, decoding and the vote's inclusion.
    const VOTING_WINDOW_MICROS: u64 = 300_000_000;

    struct Session has key {
        caller: address,
        holders: vector<address>,
        /// The sharings whose shares each holder sums.
        sources: vector<address>,
        /// infos[i]: the key and endpoint of holders[i] (`none`: no key, hence nobody to pull
        /// its aggregate share from).
        infos: vector<Option<HolderInfo>>,
        /// votes[i]: the 32-byte hash holders[i] voted for, empty if none yet.
        votes: vector<vector<u8>>,
        state_code: u8,
        /// The hash with f + 1 votes. Empty until DONE.
        result_hash: vector<u8>,
        /// Exclusive deadline for votes.
        deadline_micros: u64,
    }

    #[event]
    struct SessionCreated has drop, store {
        session_addr: address,
    }

    #[event]
    struct SessionCompleted has drop, store {
        session_addr: address,
    }

    /// Reconstruct the sum of the sharings in `sources` among `holders`; `infos` has one entry
    /// per holder.
    public fun new_session(
        caller: &signer,
        holders: vector<address>,
        sources: vector<address>,
        infos: vector<Option<HolderInfo>>,
    ): address {
        assert!(infos.length() == holders.length(), error::invalid_argument(E_INVALID_HOLDER_INFOS));
        assert!(!sources.is_empty(), error::invalid_argument(E_NO_SOURCES));
        // Aborts for a committee size the protocols do not support.
        pq_vss::derived_threshold(holders.length());
        let caller_addr = caller.address_of();
        let object_ref = object::create_sticky_object(caller_addr);
        let object_signer = object_ref.generate_signer();
        let session_addr = object_ref.address_from_constructor_ref();
        let votes = holders.map_ref(|_| vector[]);
        move_to(&object_signer, Session {
            caller: caller_addr,
            holders,
            sources,
            infos,
            votes,
            state_code: STATE__ACTIVE,
            result_hash: vector[],
            deadline_micros: timestamp::now_microseconds() + VOTING_WINDOW_MICROS,
        });
        event::emit(SessionCreated { session_addr });
        session_addr
    }

    /// "I reconstructed a value whose hash is `result_hash`." One vote per holder, strictly
    /// before the deadline. The first hash with f + 1 votes completes the session.
    public entry fun vote(holder: &signer, session_addr: address, result_hash: vector<u8>) {
        let session = &mut Session[session_addr];
        assert!(session.state_code == STATE__ACTIVE, error::invalid_state(E_WRONG_STATE));
        assert!(timestamp::now_microseconds() < session.deadline_micros, error::invalid_state(E_VOTING_CLOSED));
        assert!(result_hash.length() == HASH_BYTES, error::invalid_argument(E_INVALID_HASH));
        let (found, i) = session.holders.index_of(&holder.address_of());
        assert!(found, error::permission_denied(E_NOT_A_HOLDER));
        assert!(session.votes[i].is_empty(), error::invalid_state(E_ALREADY_VOTED));
        session.votes[i] = result_hash;
        let needed = pq_vss::derived_fault_bound(session.holders.length()) + 1;
        let same = 0;
        session.votes.for_each_ref(|v| if (v == &result_hash) same += 1);
        if (same >= needed) {
            session.result_hash = result_hash;
            session.state_code = STATE__DONE;
            event::emit(SessionCompleted { session_addr });
        }
    }

    /// Anyone can fail an unfinished session once its deadline has passed.
    public fun touch(session_addr: address) {
        let session = &mut Session[session_addr];
        if (session.state_code == STATE__ACTIVE && timestamp::now_microseconds() >= session.deadline_micros) {
            session.state_code = STATE__FAIL;
        }
    }

    entry fun touch_entry(session_addr: address) {
        touch(session_addr);
    }

    #[view]
    public fun completed(session_addr: address): bool {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state_code == STATE__DONE
    }

    #[view]
    public fun failed(session_addr: address): bool {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state_code == STATE__FAIL
    }

    #[view]
    /// The hash a completed session agreed on.
    public fun result_hash(session_addr: address): vector<u8> {
        let s = &Session[session_addr];
        assert!(s.state_code == STATE__DONE, error::invalid_state(E_NOT_COMPLETED));
        s.result_hash
    }

    #[view]
    public fun get_session_bcs(session_addr: address): vector<u8> {
        bcs::to_bytes(&Session[session_addr])
    }

    #[test_only]
    public fun deadline_for_testing(session_addr: address): u64 {
        Session[session_addr].deadline_micros
    }
}
