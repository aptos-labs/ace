// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Post-quantum DKR (resharing) for Pilvi dPRF secrets, by mask-and-open resharing ("Option C";
/// see docs/auditor/protocols.md §9.4). It replaces the constant-term check of v5's `ace::dkr`:
/// no old holder deals its own share, so there is no constant to check.
///
/// Flow (n, t, f: old committee; n', t', f': new committee; all thresholds derived, f = t - 1):
/// 1. Double dealing. Old holder j (`current_nodes[j]`) deals one dual `pq_vss` session
///    (`pq_vss::new_dual_session_with_pins`, old segment = `current_nodes`, new segment =
///    `new_nodes`): a fresh uniform mask rho_j, shared with the old code (a_j, degree <= t-1) and
///    the new code (b_j, degree <= t'-1), a_j(0) = b_j(0). The joint-code Π_LA enforces the shared
///    constant. `touch` creates one session per call. Every dual session pins, per holder in
///    either committee, the key the transition attempt's key set records for it
///    (`pq_vss::KeySet`, taken by `ace::epoch_change` when AWAIT_KEYS ends; its label is the
///    attempt's, a monotonic counter kept by `ace::network`, not the epoch number). The pins are
///    copied into `old_key_epochs` / `new_key_epochs` at creation. A holder without a key in the
///    set gets no ciphertext, cannot ACK, and is served by the reveal path, counting toward that
///    segment's reveal cap. Keys registered after AWAIT_KEYS ended are never pinned.
/// 2. Freeze Q_rho. No race: the dealing phase over the n dual sessions closes by
///    `pq_vss::dealing_phase_result`, the rule `pq_dkg` uses too. It starts when the last dual
///    session is created (`vss_start_micros`) and lasts at most `pq_vss::dealing_phase_micros()`.
///    Q_rho is frozen once at least n - f sessions succeeded and none is still open, or at the
///    deadline with at least n - f successes: Q_rho = every successful session, by dealer index.
///    Every session still open is cancelled in the same transaction, so it accepts no more
///    commits, ACKs, z uploads or reveals. Under synchrony (the ACK window is the bound; see
///    `ace::pq_vss`) every honest dealer succeeds, so at least n - f do, and Q_rho holds every
///    honest dealer. In any case |Q_rho| >= n - f includes at least n - 2f >= f + 1 honest
///    dealers. No chain randomness.
/// 3. Masked opening (off chain). Old holder i computes rho_i = sum_{j in Q_rho} a_j(beta_i), adds
///    it to its share and sends y_i = s_i + rho_i to every new holder, but only if it ACKed
///    (was not revealed in) at least f + 1 of the Q_rho sessions: at most f Q_rho dealers are
///    malicious, so one of those is honest and its a_j(beta_i) stays hidden, and then y_i hides
///    s_i. An honest old holder that was online ACKed every honest dealing, at least
///    n - f >= f + 1, so it always serves, whatever malicious dealers revealed of it. rho_i must
///    be erased together with s_i.
/// 4. Decode (off chain). New holder k RS-decodes the degree-(t-1) polynomial Delta through at
///    least t + f of the y_i, sets x = Delta(0) (the masked secret r + rho), subtracts its share
///    of the mask, s'_k = x - sum_{j in Q_rho} b_j(beta_k), persists s'_k, erases x, and calls
///    `on_new_holder_digest` with the opening digest
///      d_k = SHA3-256("ACE-PQPRF-v1/DKR-X" || session_addr || x_body),
///    session_addr as its 32 raw bytes and x_body the 551,232-byte module-element body of x
///    (54 x 256 canonical NTT-domain values, 319 bits each, LE bit-packed, no header, no length
///    prefixes). The normative definition is worker-components/pilvi/SPEC.md §10.5
///    (`pilvi::opening_digest`). The chain treats d_k as an opaque 32-byte value: it only
///    compares digests and never computes one.
/// 5. Finalize. DONE once t' + f' distinct new holders posted the same digest, which is recorded
///    as `agreed_digest`: at least t' honest new holders hold mutually consistent shares. With
///    n' >= 3f' + 1 the honest new holders alone reach t' + f'.
///
/// FAIL when the dealing phase fails (fewer than n - f dual sessions can still succeed, or fewer
/// than n - f succeeded by the deadline: the network model was violated in this attempt, and the
/// epoch change retries), or when no digest can reach t' + f' with the new holders that have not
/// posted yet. Also FAIL when the creator cancels it (`ace::epoch_change` does so when the
/// transition attempt goes to FAILED); its open dual sessions are cancelled too.
///
/// The chain never sees y_i, x or any share; it only orders the dealings and counts digests.
module ace::pq_dkr {
    use std::bcs;
    use std::error;
    use std::signer::address_of;
    use std::string::String;
    use std::vector::range;
    use aptos_framework::event;
    use aptos_framework::object::{Self, ExtendRef};
    use aptos_framework::timestamp;
    use ace::pq_dkg;
    use ace::pq_vss;
    use ace::secret_usage;

    const E_SECRET_SRC_NOT_COMPLETED: u64 = 1;
    const E_SESSION_NOT_COMPLETED: u64 = 2;
    const E_WRONG_STATE: u64 = 3;
    const E_NOT_A_NEW_HOLDER: u64 = 4;
    const E_ALREADY_POSTED: u64 = 5;
    const E_INVALID_DIGEST: u64 = 6;
    /// `key_epoch` is the reserved `pq_vss::no_key_epoch()`.
    const E_INVALID_KEY_EPOCH: u64 = 7;
    const E_ONLY_CALLER_CAN_DO_THIS: u64 = 8;

    /// Dual VSS sessions are being created, one per touch().
    const STATE__START_VSSS: u8 = 0;
    /// Every dual session exists; the dealing phase runs until Q_rho is frozen (module docs).
    const STATE__VSS_IN_PROGRESS: u8 = 1;
    const STATE__DONE: u8 = 2;
    const STATE__FAIL: u8 = 3;
    /// Q_rho is frozen; waiting for t' + f' matching new-holder digests. (Numbered after DONE and
    /// FAIL so those keep the codes they have in dkg / dkr / pq_dkg.)
    const STATE__AWAIT_DIGESTS: u8 = 4;

    const DIGEST_BYTES: u64 = 32;

    struct Session has key {
        caller: address,
        /// The pq_dkg session that created this secret lineage (its keypair_id).
        original_session: address,
        /// A completed pq_dkg or pq_dkr session.
        previous_session: address,
        expected_usage: u64,
        note: String,
        current_nodes: vector<address>,
        current_threshold: u64,
        new_nodes: vector<address>,
        /// Derived from new_nodes.length(); never configured.
        new_threshold: u64,
        state_code: u8,
        /// vss_sessions[j] is the dual pq_vss session dealt by current_nodes[j].
        vss_sessions: vector<address>,
        /// Q_rho: indices into vss_sessions (= into current_nodes) of every dual session that
        /// succeeded, ascending. Empty until frozen, then at least n - f entries.
        q_rho: vector<u64>,
        /// new_holder_digests[k]: the 32-byte digest posted by new_nodes[k], empty if none yet.
        /// Empty until Q_rho is frozen, then new_nodes.length() entries.
        new_holder_digests: vector<vector<u8>>,
        /// The digest posted by t' + f' new holders. Empty until DONE.
        agreed_digest: vector<u8>,
        /// The transition attempt's key label (the key set's label).
        key_epoch: u64,
        /// old_key_epochs[i]: the key_epoch every dual session pins for current_nodes[i]
        /// (`key_epoch`, or `pq_vss::no_key_epoch()` if absent from the attempt's key set).
        old_key_epochs: vector<u64>,
        /// new_key_epochs[k]: the same for new_nodes[k].
        new_key_epochs: vector<u64>,
        /// Block timestamp at which the session entered VSS_IN_PROGRESS (every dual session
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
    /// Q_rho was frozen; old holders can now compute and send their masked shares.
    struct MaskDealersFrozen has drop, store {
        session_addr: address,
        q_rho: vector<u64>,
    }

    #[event]
    struct SessionCompleted has drop, store {
        session_addr: address,
    }

    /// Reshare the secret held after `previous_session` (a completed `pq_dkg` or `pq_dkr`
    /// session) to `new_nodes`. The new threshold is derived from `new_nodes.length()`. The dual
    /// sessions pin the keys `key_set` records for both committees (see module docs).
    public fun new_session(
        caller: &signer,
        previous_session: address,
        new_nodes: vector<address>,
        key_set: pq_vss::KeySet,
    ): address acquires Session {
        let key_epoch = pq_vss::key_set_label(&key_set);
        assert!(key_epoch != pq_vss::no_key_epoch(), error::invalid_argument(E_INVALID_KEY_EPOCH));
        let is_dkg = pq_dkg::completed(previous_session);
        let is_dkr = completed(previous_session);
        assert!(is_dkg || is_dkr, error::invalid_argument(E_SECRET_SRC_NOT_COMPLETED));
        let new_threshold = pq_vss::derived_threshold(new_nodes.length());
        let (original_session, current_nodes, current_threshold) = if (is_dkr) {
            let prev = &Session[previous_session];
            (prev.original_session, prev.new_nodes, prev.new_threshold)
        } else {
            let (nodes, threshold) = pq_dkg::params_for_resharing(previous_session);
            (previous_session, nodes, threshold)
        };
        let (expected_usage, note) = if (is_dkr) {
            usage_and_note(previous_session)
        } else {
            pq_dkg::usage_and_note(previous_session)
        };
        secret_usage::validate_metadata(expected_usage, &note);
        let old_key_epochs = pq_vss::key_set_pins(&key_set, &current_nodes);
        let new_key_epochs = pq_vss::key_set_pins(&key_set, &new_nodes);

        let caller_addr = address_of(caller);
        let object_ref = object::create_sticky_object(caller_addr);
        let object_signer = object_ref.generate_signer();
        let extend_ref = object_ref.generate_extend_ref();
        let session_addr = object_ref.address_from_constructor_ref();
        move_to(&object_signer, Session {
            caller: caller_addr,
            original_session,
            previous_session,
            expected_usage,
            note,
            current_nodes,
            current_threshold,
            new_nodes,
            new_threshold,
            state_code: STATE__START_VSSS,
            vss_sessions: vector[],
            q_rho: vector[],
            new_holder_digests: vector[],
            agreed_digest: vector[],
            key_epoch,
            old_key_epochs,
            new_key_epochs,
            vss_start_micros: 0,
        });
        move_to(&object_signer, SignerStore { extend_ref });
        event::emit(SessionCreated { session_addr });
        session_addr
    }

    /// Advances the session: creates the next dual session, or closes the dealing phase (module
    /// docs, step 2): freezes Q_rho and cancels the sessions still open, or FAILs. Anyone may call
    /// it; old holders call it again after the phase deadline.
    public fun touch(session_addr: address) acquires Session, SignerStore {
        let session = &mut Session[session_addr];
        if (session.state_code == STATE__START_VSSS) {
            let idx = session.vss_sessions.length();
            if (idx >= session.current_nodes.length()) {
                session.state_code = STATE__VSS_IN_PROGRESS;
                session.vss_start_micros = timestamp::now_microseconds();
                return;
            };
            let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
            let pins = session.old_key_epochs;
            pins.append(session.new_key_epochs);
            let vss_addr = pq_vss::new_dual_session_with_pins(
                &caller, session.current_nodes[idx], session.current_nodes, session.new_nodes, pins,
            );
            session.vss_sessions.push_back(vss_addr);
        } else if (session.state_code == STATE__VSS_IN_PROGRESS) {
            let vss = session.vss_sessions;
            let (done, fail) = pq_vss::dealing_phase_result(&vss, session.vss_start_micros);
            if (!done && !fail) return;
            // The phase is over: every session still open is cancelled (no-op on finished ones).
            let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
            vss.for_each_ref(|v| pq_vss::cancel(&caller, *v));
            if (done) {
                let q_rho = range(0, vss.length()).filter(|j| pq_vss::completed(vss[*j]));
                session.q_rho = q_rho;
                session.new_holder_digests = session.new_nodes.map_ref(|_| vector[]);
                session.state_code = STATE__AWAIT_DIGESTS;
                event::emit(MaskDealersFrozen { session_addr, q_rho });
            } else {
                session.state_code = STATE__FAIL;
            }
        }
    }

    /// New holder ACK: "I decoded x, persisted s'_k and erased x". `digest` is the opaque 32-byte
    /// opening digest of pilvi SPEC.md §10.5 (see module docs). One post per new holder.
    /// Finalizes the session at t' + f' matching digests.
    public entry fun on_new_holder_digest(new_holder: &signer, session_addr: address, digest: vector<u8>) acquires Session {
        let session = &mut Session[session_addr];
        assert!(session.state_code == STATE__AWAIT_DIGESTS, error::invalid_state(E_WRONG_STATE));
        assert!(digest.length() == DIGEST_BYTES, error::invalid_argument(E_INVALID_DIGEST));
        let (found, k) = session.new_nodes.index_of(&address_of(new_holder));
        assert!(found, error::permission_denied(E_NOT_A_NEW_HOLDER));
        assert!(session.new_holder_digests[k].is_empty(), error::invalid_state(E_ALREADY_POSTED));
        session.new_holder_digests[k] = digest;
        let quorum = 2 * session.new_threshold - 1; // t' + f'
        if (count_equal(&session.new_holder_digests, &digest) >= quorum) {
            session.agreed_digest = digest;
            session.state_code = STATE__DONE;
            event::emit(SessionCompleted { session_addr });
        } else if (!quorum_reachable(&session.new_holder_digests, quorum)) {
            session.state_code = STATE__FAIL;
        };
    }

    fun count_equal(digests: &vector<vector<u8>>, d: &vector<u8>): u64 {
        let c = 0;
        digests.for_each_ref(|e| if (e == d) c += 1);
        c
    }

    /// Whether some digest can still reach `quorum` if every holder that has not posted yet
    /// posts it.
    fun quorum_reachable(digests: &vector<vector<u8>>, quorum: u64): bool {
        let remaining = 0;
        let best = 0;
        digests.for_each_ref(|d| {
            if (d.is_empty()) {
                remaining += 1;
            } else {
                let c = count_equal(digests, d);
                if (c > best) best = c;
            }
        });
        best + remaining >= quorum
    }

    /// Creator only. Abandons an unfinished DKR: FAIL, and every dual session still open is
    /// cancelled. No-op on a DONE or failed session.
    public fun cancel(caller: &signer, session_addr: address) acquires Session, SignerStore {
        let session = &mut Session[session_addr];
        assert!(session.caller == address_of(caller), error::permission_denied(E_ONLY_CALLER_CAN_DO_THIS));
        if (session.state_code == STATE__DONE || session.state_code == STATE__FAIL) return;
        session.state_code = STATE__FAIL;
        let signer = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
        session.vss_sessions.for_each_ref(|v| pq_vss::cancel(&signer, *v));
    }

    entry fun touch_entry(session_addr: address) acquires Session, SignerStore {
        touch(session_addr);
    }

    /// Standalone DKR (outside an epoch change): snapshots both committees' keys under
    /// `key_epoch` now.
    entry fun new_session_entry(caller: &signer, previous_session: address, new_nodes: vector<address>, key_epoch: u64) acquires Session {
        let nodes = new_nodes;
        if (completed(previous_session)) {
            nodes.append(Session[previous_session].new_nodes);
        } else if (pq_dkg::completed(previous_session)) {
            let (old, _) = pq_dkg::params_for_resharing(previous_session);
            nodes.append(old);
        };
        new_session(caller, previous_session, new_nodes, pq_vss::key_set_snapshot(key_epoch, nodes));
    }

    // ── Read API ─────────────────────────────────────────────────────────────

    public fun is_session(addr: address): bool {
        exists<Session>(addr)
    }

    public fun completed(session_addr: address): bool acquires Session {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state_code == STATE__DONE
    }

    public fun failed(session_addr: address): bool acquires Session {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state_code == STATE__FAIL
    }

    /// (original_session, new_nodes, new_threshold) of a completed session.
    public fun params_for_resharing(session_addr: address): (address, vector<address>, u64) acquires Session {
        let s = &Session[session_addr];
        assert!(s.state_code == STATE__DONE, error::invalid_state(E_SESSION_NOT_COMPLETED));
        (s.original_session, s.new_nodes, s.new_threshold)
    }

    /// (vss_sessions, Q_rho (ascending dealer indices), agreed digest) of a completed session.
    public fun result(session_addr: address): (vector<address>, vector<u64>, vector<u8>) acquires Session {
        let s = &Session[session_addr];
        assert!(s.state_code == STATE__DONE, error::invalid_state(E_SESSION_NOT_COMPLETED));
        (s.vss_sessions, s.q_rho, s.agreed_digest)
    }

    #[view]
    /// Q_rho (indices into the dual VSS sessions / old nodes, ascending). Empty until frozen.
    /// Old holders read it to compute rho_i before the session is DONE.
    public fun q_rho(session_addr: address): vector<u64> acquires Session {
        Session[session_addr].q_rho
    }

    /// (keypair_id, scheme, usage, note) for `network::StateViewV0` annotations. keypair_id is the
    /// original pq_dkg session; scheme is `secret_usage::group_scheme_none()`.
    public fun keypair_id_scheme_usage_and_note(addr: address): (address, u8, u64, String) acquires Session {
        let s = &Session[addr];
        (s.original_session, secret_usage::group_scheme_none(), s.expected_usage, s.note)
    }

    public fun usage_and_note(addr: address): (u64, String) acquires Session {
        let s = &Session[addr];
        (s.expected_usage, s.note)
    }

    #[view]
    public fun get_session_bcs(session_addr: address): vector<u8> acquires Session {
        bcs::to_bytes(&Session[session_addr])
    }

    // ── Test-only API ────────────────────────────────────────────────────────

    #[test_only]
    public fun vss_sessions_for_testing(session_addr: address): vector<address> acquires Session {
        Session[session_addr].vss_sessions
    }

    #[test_only]
    public fun state_code_for_testing(session_addr: address): u8 acquires Session {
        Session[session_addr].state_code
    }

    #[test_only]
    public fun state_await_digests(): u8 { STATE__AWAIT_DIGESTS }

    #[test_only]
    public fun vss_start_micros_for_testing(session_addr: address): u64 acquires Session {
        Session[session_addr].vss_start_micros
    }
}
