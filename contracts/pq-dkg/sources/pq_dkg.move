// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Post-quantum DKG for Pilvi dPRF secrets. See docs/auditor/protocols.md §9.3.
///
/// Same structure as `ace::dkg`: every worker deals one `ace::pq_vss` session toward all
/// workers, and the root secret is r = sum_{j in Q} f_j(0), with share s_k = sum_{j in Q} f_j(beta_k)
/// computed off-chain by each worker. Differences from v5:
/// - The threshold is derived from the worker count (t = floor((n-1)/3) + 1, 4 <= n <= 20); there
///   is no threshold parameter.
/// - No public key is produced (no `secretly_scaled_element`, no share PKs).
/// - No race to finalize: the dealing phase closes by `pq_vss::dealing_phase_result`, the same
///   rule `pq_dkr` uses (docs/auditor/protocols.md §9.3). It starts when the last VSS session
///   is created (`vss_start_micros`) and lasts at most `pq_vss::dealing_phase_micros()`, f being
///   floor((n-1)/3) of the n workers:
///   - DONE once at least n - f sessions succeeded and none is still open, or at the deadline
///     with at least n - f successes. Q = every successful session; the sessions still open are
///     cancelled. Dealers that never deal, never get enough ACKs, or fail a reveal check are
///     excluded.
///   - FAIL once fewer than n - f sessions can still succeed, or at the deadline with fewer than
///     n - f successes, or when the creator cancels it (`ace::epoch_change` does so when the
///     transition attempt goes to FAILED).
///   Under synchrony (the ACK window is the bound; see `ace::pq_vss`) every honest dealer
///   succeeds, so at least n - f do; fewer means the network model was violated in this attempt
///   and the epoch change retries. Privacy needs only t = f + 1 dealings in Q (one honest),
///   which n - f implies.
///
/// Recipient keys: every VSS session pins, per worker, the key the transition attempt's key set
/// records for it (`pq_vss::KeySet`, taken by `ace::epoch_change` when AWAIT_KEYS ends; its label
/// is the attempt's, a monotonic counter kept by `ace::network`, not the epoch number). A worker
/// without a key in the set gets no ciphertext and is served by the reveal path (counts toward
/// f). The pins are copied into `worker_key_epochs` at creation. The share is stored under the
/// attempt's label (`key_epoch`).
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
    use aptos_framework::timestamp;
    use ace::pq_vss;
    use ace::secret_usage;

    const E_ONLY_CALLER_CAN_DO_THIS: u64 = 1;
    const E_SESSION_NOT_COMPLETED: u64 = 2;
    const E_NOT_PQ_USAGE: u64 = 3;
    /// `key_epoch` is the reserved `pq_vss::no_key_epoch()`.
    const E_INVALID_KEY_EPOCH: u64 = 4;

    /// VSS sessions are being created one per touch().
    const STATE__START_VSSS: u8 = 0;
    /// All VSS sessions exist; the dealing phase runs (see module docs).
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
        /// The transition attempt's key label (the key set's label).
        key_epoch: u64,
        /// worker_key_epochs[i]: the `pq_share_key` key_epoch every VSS session pins for
        /// workers[i] (`key_epoch`, or `pq_vss::no_key_epoch()` if the worker has no key in the
        /// attempt's key set).
        worker_key_epochs: vector<u64>,
        /// Block timestamp at which the session entered VSS_IN_PROGRESS (every VSS session
        /// created): the start of the dealing phase, whose deadline is
        /// `vss_start_micros + pq_vss::dealing_phase_micros()`. 0 before.
        vss_start_micros: u64,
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
    /// (`secret_usage::usage_is_pq`). The VSS sessions pin the keys `key_set` records for the
    /// workers (see module docs).
    public fun new_session(
        caller: &signer,
        workers: vector<address>,
        expected_usage: u64,
        note: String,
        key_set: pq_vss::KeySet,
    ): address {
        let key_epoch = pq_vss::key_set_label(&key_set);
        assert!(key_epoch != pq_vss::no_key_epoch(), error::invalid_argument(E_INVALID_KEY_EPOCH));
        let worker_key_epochs = pq_vss::key_set_pins(&key_set, &workers);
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
            worker_key_epochs,
            vss_start_micros: 0,
        });
        move_to(&object_signer, SignerStore { extend_ref });
        event::emit(SessionCreated { session_addr });
        session_addr
    }

    /// Standalone DKG (outside an epoch change): snapshots the workers' keys under `key_epoch`
    /// now.
    entry fun new_session_entry(caller: &signer, workers: vector<address>, expected_usage: u64, note: String, key_epoch: u64) {
        new_session(caller, workers, expected_usage, note, pq_vss::key_set_snapshot(key_epoch, workers));
    }

    /// Advances the session: creates the next VSS session, or closes the dealing phase (module
    /// docs). Anyone may call it; workers call it again after the phase deadline.
    public fun touch(session_addr: address) acquires Session, SignerStore {
        let session = &mut Session[session_addr];
        if (session.state == STATE__START_VSSS) {
            let idx = session.vss_sessions.length();
            if (idx >= session.workers.length()) {
                session.state = STATE__VSS_IN_PROGRESS;
                session.vss_start_micros = timestamp::now_microseconds();
                return;
            };
            let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
            let vss_addr = pq_vss::new_session_with_pins(&caller, session.workers[idx], session.workers, session.worker_key_epochs);
            session.vss_sessions.push_back(vss_addr);
        } else if (session.state == STATE__VSS_IN_PROGRESS) {
            let (done, fail) = pq_vss::dealing_phase_result(&session.vss_sessions, session.vss_start_micros);
            if (!done && !fail) return;
            // Q is fixed now: every session still open is cancelled (no-op on finished ones).
            let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
            session.vss_sessions.for_each_ref(|v| pq_vss::cancel(&caller, *v));
            if (done) {
                session.qualified = session.vss_sessions.map_ref(|vss| pq_vss::completed(*vss));
                session.state = STATE__DONE;
                event::emit(SessionCompleted { session_addr });
            } else {
                session.state = STATE__FAIL;
            }
        }
    }

    entry fun touch_entry(session_addr: address) acquires Session, SignerStore {
        touch(session_addr);
    }

    /// Creator only. Abandons an unfinished DKG: FAIL, and every VSS session still open is
    /// cancelled (accepts no more commits, ACKs or reveals). No-op on a DONE session.
    public fun cancel(caller: &signer, session_addr: address) acquires Session, SignerStore {
        let session = &mut Session[session_addr];
        assert!(session.caller == address_of(caller), error::permission_denied(E_ONLY_CALLER_CAN_DO_THIS));
        if (session.state == STATE__DONE) return;
        session.state = STATE__FAIL;
        let signer = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
        session.vss_sessions.for_each_ref(|v| pq_vss::cancel(&signer, *v));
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

    #[test_only]
    public fun vss_start_micros_for_testing(session_addr: address): u64 acquires Session {
        Session[session_addr].vss_start_micros
    }
}
