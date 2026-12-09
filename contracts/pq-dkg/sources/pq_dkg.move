// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Post-quantum DKG for Pilvi dPRF secrets. See docs/proposals/pq-threshold-prf.md §5.
///
/// Same structure as `ace::dkg`: every worker deals one `ace::pq_vss` session toward all
/// workers, and the root secret is r = sum_{j in Q} f_j(0), with share s_k = sum_{j in Q} f_j(beta_k)
/// computed off-chain by each worker. Differences from v5:
/// - The threshold is derived from the worker count (t = floor((n-1)/3) + 1, 4 <= n <= 20); there
///   is no threshold parameter.
/// - No public key is produced (no `secretly_scaled_element`, no share PKs).
/// - Q is the set of VSS sessions completed when the DKG finalizes (at least t of them, so Q
///   contains an honest dealer). Dealers that never deal, never get enough ACKs, or fail a reveal
///   check are excluded.
///
/// Recipient keys: every VSS session pins, per worker, only a `pq_share_key` with key_epoch >=
/// `key_epoch` (the label of the transition attempt that creates the secret, a monotonic counter
/// kept by `ace::network`, not the epoch number; `ace::epoch_change` waits for those keys before
/// creating the DKG). A worker without one gets no ciphertext and is served by the reveal path
/// (`pq_vss::new_session_fresh_keys`). The share is stored under the same label.
///
/// Client guide: as for `ace::dkg`. Touch the session; for each `vss_sessions[i]`, worker i is
/// the dealer and everyone else (including worker i) is a recipient. Once DONE, sum the shares
/// of the sessions flagged in `qualified`.
module ace::pq_dkg {
    use std::bcs;
    use std::error;
    use std::signer::address_of;
    use std::string::String;
    use aptos_framework::event;
    use aptos_framework::object::{Self, ExtendRef};
    use ace::pq_vss;
    use ace::secret_usage;

    const E_ONLY_CALLER_CAN_DO_THIS: u64 = 1;
    const E_SESSION_NOT_COMPLETED: u64 = 2;
    const E_NOT_PQ_USAGE: u64 = 3;
    /// `key_epoch` is the reserved `pq_vss::no_key_epoch()`.
    const E_INVALID_KEY_EPOCH: u64 = 4;

    /// VSS sessions are being created one per touch().
    const STATE__START_VSSS: u8 = 0;
    /// All VSS sessions exist; waiting for at least `threshold` of them to complete.
    const STATE__VSS_IN_PROGRESS: u8 = 1;
    const STATE__DONE: u8 = 2;
    const STATE__FAIL: u8 = 3;

    struct Session has key {
        caller: address,
        workers: vector<address>,
        /// Derived from workers.length(); never configured.
        threshold: u64,
        expected_usage: u64,
        note: String,
        state: u8,
        vss_sessions: vector<address>,
        /// qualified[i]: vss_sessions[i] is in Q. Empty until DONE.
        qualified: vector<bool>,
        /// Minimum `pq_share_key` key_epoch the VSS sessions pin (the transition attempt's label).
        key_epoch: u64,
    }

    struct SignerStore has key {
        extend_ref: ExtendRef,
    }

    #[event]
    struct SessionCreated has drop, store {
        session_addr: address,
    }

    #[event]
    struct SessionCompleted has drop, store {
        session_addr: address,
    }

    /// Start a PQ DKG among `workers`. `expected_usage` must be a PQ usage
    /// (`secret_usage::usage_is_pq`). The VSS sessions pin only share keys with key_epoch >=
    /// `key_epoch` (see module docs).
    public fun new_session(
        caller: &signer,
        workers: vector<address>,
        expected_usage: u64,
        note: String,
        key_epoch: u64,
    ): address {
        assert!(key_epoch != pq_vss::no_key_epoch(), error::invalid_argument(E_INVALID_KEY_EPOCH));
        secret_usage::validate_metadata(expected_usage, &note);
        assert!(secret_usage::usage_is_pq(expected_usage), error::invalid_argument(E_NOT_PQ_USAGE));
        let threshold = pq_vss::derived_threshold(workers.length());

        let caller_addr = address_of(caller);
        let object_ref = object::create_sticky_object(caller_addr);
        let object_signer = object_ref.generate_signer();
        let extend_ref = object_ref.generate_extend_ref();
        let session_addr = object_ref.address_from_constructor_ref();
        move_to(&object_signer, Session {
            caller: caller_addr,
            workers,
            threshold,
            expected_usage,
            note,
            state: STATE__START_VSSS,
            vss_sessions: vector[],
            qualified: vector[],
            key_epoch,
        });
        move_to(&object_signer, SignerStore { extend_ref });
        event::emit(SessionCreated { session_addr });
        session_addr
    }

    entry fun new_session_entry(caller: &signer, workers: vector<address>, expected_usage: u64, note: String, key_epoch: u64) {
        new_session(caller, workers, expected_usage, note, key_epoch);
    }

    public fun touch(session_addr: address) acquires Session, SignerStore {
        let session = &mut Session[session_addr];
        if (session.state == STATE__START_VSSS) {
            let idx = session.vss_sessions.length();
            if (idx >= session.workers.length()) {
                session.state = STATE__VSS_IN_PROGRESS;
                return;
            };
            let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
            let vss_addr = pq_vss::new_session_fresh_keys(&caller, session.workers[idx], session.workers, session.key_epoch);
            session.vss_sessions.push_back(vss_addr);
        } else if (session.state == STATE__VSS_IN_PROGRESS) {
            let flags = session.vss_sessions.map_ref(|vss| pq_vss::completed(*vss));
            let num_done = flags.filter(|f| *f).length();
            if (num_done >= session.threshold) {
                session.qualified = flags;
                session.state = STATE__DONE;
                event::emit(SessionCompleted { session_addr });
            }
        }
    }

    entry fun touch_entry(session_addr: address) acquires Session, SignerStore {
        touch(session_addr);
    }

    public fun cancel(caller: &signer, session_addr: address) acquires Session {
        let session = &mut Session[session_addr];
        assert!(session.caller == address_of(caller), error::permission_denied(E_ONLY_CALLER_CAN_DO_THIS));
        session.state = STATE__FAIL;
    }

    // ── Read API ─────────────────────────────────────────────────────────────

    public fun is_session(addr: address): bool {
        exists<Session>(addr)
    }

    public fun completed(session_addr: address): bool acquires Session {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state == STATE__DONE
    }

    public fun failed(session_addr: address): bool acquires Session {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state == STATE__FAIL
    }

    /// (workers, threshold) of a completed session: the share holders and their threshold, which
    /// `pq_dkr` reshares from.
    public fun params_for_resharing(session_addr: address): (vector<address>, u64) acquires Session {
        let session = &Session[session_addr];
        assert!(session.state == STATE__DONE, error::invalid_state(E_SESSION_NOT_COMPLETED));
        (session.workers, session.threshold)
    }

    /// (vss_sessions, qualified) of a completed session.
    public fun vss_sessions_and_qualified(session_addr: address): (vector<address>, vector<bool>) acquires Session {
        let session = &Session[session_addr];
        assert!(session.state == STATE__DONE, error::invalid_state(E_SESSION_NOT_COMPLETED));
        (session.vss_sessions, session.qualified)
    }

    /// (keypair_id, scheme, usage, note) for `network::StateViewV0` annotations. A DKG session is
    /// its own keypair_id; scheme is `secret_usage::group_scheme_none()`.
    public fun keypair_id_scheme_usage_and_note(addr: address): (address, u8, u64, String) acquires Session {
        let s = &Session[addr];
        (addr, secret_usage::group_scheme_none(), s.expected_usage, s.note)
    }

    public fun usage_and_note(addr: address): (u64, String) acquires Session {
        let s = &Session[addr];
        (s.expected_usage, s.note)
    }

    #[view]
    public fun get_session_bcs(session_addr: address): vector<u8> acquires Session {
        bcs::to_bytes(&Session[session_addr])
    }

    #[test_only]
    public fun vss_sessions_for_testing(session_addr: address): vector<address> acquires Session {
        Session[session_addr].vss_sessions
    }
}
