// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Post-quantum DKG for Pilvi dPRF secrets. See docs/auditor/protocols.md §6.3.
///
/// Every worker deals one `ace::pq_vss` session toward all workers, and the root secret is
/// r = sum_{j in Q} f_j(0), with share s_k = sum_{j in Q} f_j(beta_k) computed off-chain by each
/// worker.
/// - The threshold is derived from the worker count (t = floor((n-1)/3) + 1, 4 <= n <= 20); there
///   is no threshold parameter. No public key is produced.
/// - No race to finalize: the dealing phase closes by `pq_vss::dealing_phase_result`, the same
///   rule `pq_dkr` uses (docs/auditor/protocols.md §6.3). It starts when the last VSS session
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
/// Holder info: every VSS session carries, per worker, the key and endpoint the worker is
/// reached by (`pq_vss::HolderInfo`; the epoch-change attempt passes the registrations it
/// collected to `new_session` together with its epoch-change id, the address of its
/// `epoch_change` session). A worker without a key gets no ciphertext and is served by the
/// reveal path (counts toward f). The infos are kept in `worker_infos`. The share is stored
/// under the attempt's epoch-change id (`epoch_change`).
///
/// Client guide: touch the session; for each `vss_sessions[i]`, worker i is the dealer and
/// every worker (including worker i) is a recipient. Once DONE, sum the shares of the sessions
/// flagged in `qualified`.
module ace::pq_dkg {
    use std::bcs;
    use std::error;
    use std::option::Option;
    use std::signer::address_of;
    use std::string::String;
    use aptos_framework::event;
    use aptos_framework::object::{Self, ExtendRef};
    use aptos_framework::timestamp;
    use ace::pq_vss::{Self, HolderInfo};
    use ace::secret_usage::{Self, Secret};

    const E_ONLY_CALLER_CAN_DO_THIS: u64 = 1;
    const E_SESSION_NOT_COMPLETED: u64 = 2;
    /// `worker_infos` does not have one entry per worker.
    const E_INVALID_HOLDER_INFOS: u64 = 3;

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
        /// The epoch-change id of the attempt.
        epoch_change: address,
        /// worker_infos[i]: the key and endpoint every VSS session uses for workers[i] (`none`:
        /// the worker has no key).
        worker_infos: vector<Option<HolderInfo>>,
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

    /// `new_session` as a transaction (`worker_infos` = BCS `vector<Option<pq_vss::HolderInfo>>`).
    public entry fun new_session_entry(
        caller: &signer,
        workers: vector<address>,
        expected_usage: u64,
        note: String,
        epoch_change: address,
        worker_infos: vector<u8>,
    ) {
        new_session(caller, workers, expected_usage, note, epoch_change, pq_vss::parse_holder_infos(worker_infos));
    }

    /// Start a PQ DKG among `workers` (`expected_usage` and `note`: see
    /// `secret_usage::validate_metadata`) for the attempt `epoch_change`, whose VSS sessions
    /// carry `worker_infos` (one per worker; see module docs).
    public fun new_session(
        caller: &signer,
        workers: vector<address>,
        expected_usage: u64,
        note: String,
        epoch_change: address,
        worker_infos: vector<Option<HolderInfo>>,
    ): address {
        assert!(worker_infos.length() == workers.length(), error::invalid_argument(E_INVALID_HOLDER_INFOS));
        secret_usage::validate_metadata(expected_usage, &note);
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
            epoch_change,
            worker_infos,
            vss_start_micros: 0,
        });
        move_to(&object_signer, SignerStore { extend_ref });
        event::emit(SessionCreated { session_addr });
        session_addr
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
            let vss_addr = pq_vss::new_session(&caller, session.workers[idx], session.workers, session.worker_infos);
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

    public fun is_session(addr: address): bool {
        exists<Session>(addr)
    }

    #[view]
    public fun completed(session_addr: address): bool acquires Session {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state == STATE__DONE
    }

    #[view]
    public fun failed(session_addr: address): bool acquires Session {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state == STATE__FAIL
    }

    /// (vss_sessions, qualified) of a completed session.
    #[view]
    public fun vss_sessions_and_qualified(session_addr: address): (vector<address>, vector<bool>) acquires Session {
        let session = &Session[session_addr];
        assert!(session.state == STATE__DONE, error::invalid_state(E_SESSION_NOT_COMPLETED));
        (session.vss_sessions, session.qualified)
    }

    /// The secret a completed session created: it is its own keypair_id and producing session.
    public fun secret_of(session_addr: address): Secret acquires Session {
        let s = &Session[session_addr];
        assert!(s.state == STATE__DONE, error::invalid_state(E_SESSION_NOT_COMPLETED));
        secret_usage::new_secret(session_addr, session_addr, s.expected_usage, s.note)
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
