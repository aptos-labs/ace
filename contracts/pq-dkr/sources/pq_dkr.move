// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Post-quantum DKR (resharing) for Pilvi dPRF secrets, by mask-and-open resharing ("Option C";
/// see docs/auditor/protocols.md §6.4). No old holder deals its own share, so there is no
/// constant term to check.
///
/// Flow (n, t, f: old committee; n', t', f': new committee; all thresholds derived, f = t - 1):
/// 1. Double dealing. Old holder j (`current_nodes[j]`) deals one dual `pq_vss` session
///    (`pq_vss::new_dual_session`, old segment = `current_nodes`, new segment = `new_nodes`): a
///    fresh uniform mask rho_j, shared with the old code (a_j, degree <= t-1) and the new code
///    (b_j, degree <= t'-1), a_j(0) = b_j(0). The joint-code Π_LA enforces the shared constant.
///    `touch` creates one session per call. Every dual session carries, per holder in either
///    committee, the key and endpoint the holder is reached by (`pq_vss::HolderInfo`; the
///    epoch-change attempt passes the registrations it collected to `new_session` with its
///    epoch-change id, the address of its `epoch_change` session). The infos are kept in
///    `old_infos` / `new_infos`. A holder without a key gets no ciphertext, cannot ACK, and is
///    served by the reveal path, counting toward that segment's reveal cap.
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
/// 5. The opening window starts when Q_rho freezes. Every honest new holder must finish
///    step 4 in that window. Only unanimity closes it early. Otherwise touch decides at
///    the deadline using n' - f' equal digests submitted strictly before the deadline.
///    Old holders stop serving openings when the window closes.
///
/// FAIL if fewer than n - f dual sessions can succeed, if either phase misses its quorum
/// at its deadline, or if the epoch change cancels an unfinished DKR.
///
/// The chain never sees y_i, x or any share; it only orders the dealings and counts digests.
module ace::pq_dkr {
    use std::bcs;
    use std::error;
    use std::option::Option;
    use std::string::String;
    use std::vector::range;
    use aptos_framework::event;
    use aptos_framework::object::{Self, ExtendRef};
    use aptos_framework::timestamp;
    use ace::pq_vss::{Self, HolderInfo};
    use ace::secret_usage::{Self, Secret};

    const E_SESSION_NOT_COMPLETED: u64 = 2;
    const E_WRONG_STATE: u64 = 3;
    const E_NOT_A_NEW_HOLDER: u64 = 4;
    const E_ALREADY_POSTED: u64 = 5;
    const E_INVALID_DIGEST: u64 = 6;
    const E_ONLY_CALLER_CAN_DO_THIS: u64 = 8;
    const E_OPENING_WINDOW_CLOSED: u64 = 9;
    /// `old_infos` / `new_infos` do not have one entry per node.
    const E_INVALID_HOLDER_INFOS: u64 = 10;

    /// Dual VSS sessions are being created, one per touch().
    const STATE__START_VSSS: u8 = 0;
    /// Every dual session exists; the dealing phase runs until Q_rho is frozen (module docs).
    const STATE__VSS_IN_PROGRESS: u8 = 1;
    const STATE__DONE: u8 = 2;
    const STATE__FAIL: u8 = 3;
    /// Q_rho is frozen. The opening window is running. (Numbered after DONE and
    /// FAIL so those keep the codes they have in pq_dkg.)
    const STATE__AWAIT_DIGESTS: u8 = 4;

    const DIGEST_BYTES: u64 = 32;
    /// Five minutes for discovery, pulls, decoding, durable storage and digest inclusion.
    const OPENING_WINDOW_MICROS: u64 = 300_000_000;

    struct Session has key {
        caller: address,
        /// The pq_dkg session that created this secret lineage (its keypair_id).
        original_session: address,
        /// The pq_dkg or pq_dkr session whose output `current_nodes` hold (possibly in an earlier
        /// version of the contracts).
        previous_session: address,
        /// The epoch-change id under which `current_nodes` store their shares of the secret.
        old_epoch_change: address,
        expected_usage: u64,
        note: String,
        current_nodes: vector<address>,
        /// Derived from current_nodes.length(); never configured.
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
        /// The digest posted by at least n' - f' new holders. Empty until DONE.
        agreed_digest: vector<u8>,
        /// The epoch-change id of the attempt.
        epoch_change: address,
        /// old_infos[i]: the key and endpoint every dual session uses for current_nodes[i]
        /// (`none`: no key).
        old_infos: vector<Option<HolderInfo>>,
        /// new_infos[k]: the same for new_nodes[k].
        new_infos: vector<Option<HolderInfo>>,
        /// Block timestamp at which the session entered VSS_IN_PROGRESS (every dual session
        /// created): the start of the dealing phase, whose deadline is
        /// `vss_start_micros + pq_vss::dealing_phase_micros()`. 0 before.
        vss_start_micros: u64,
        /// Exclusive deadline for digest submissions. Zero until Q_rho freezes.
        opening_deadline_micros: u64,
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

    /// `new_session` as a transaction. `secret` is given as its parts (`keypair_id`, `session`,
    /// `expected_usage`, `note`: the fields of `secret_usage::Secret`); `old_infos` and
    /// `new_infos` are BCS `vector<Option<pq_vss::HolderInfo>>`.
    public entry fun new_session_entry(
        caller: &signer,
        keypair_id: address,
        previous_session: address,
        expected_usage: u64,
        note: String,
        old_epoch_change: address,
        current_nodes: vector<address>,
        new_nodes: vector<address>,
        epoch_change: address,
        old_infos: vector<u8>,
        new_infos: vector<u8>,
    ) {
        new_session(
            caller, secret_usage::new_secret(keypair_id, previous_session, expected_usage, note),
            old_epoch_change, current_nodes, new_nodes, epoch_change,
            pq_vss::parse_holder_infos(old_infos), pq_vss::parse_holder_infos(new_infos),
        );
    }

    /// Reshare `secret` from `current_nodes`, which store their shares of it under
    /// `old_epoch_change`, to `new_nodes`, for the attempt `epoch_change`. Both thresholds are
    /// derived from the committee sizes. The dual sessions carry `old_infos` (one per current
    /// node) and `new_infos` (one per new node); see module docs.
    public fun new_session(
        caller: &signer,
        secret: Secret,
        old_epoch_change: address,
        current_nodes: vector<address>,
        new_nodes: vector<address>,
        epoch_change: address,
        old_infos: vector<Option<HolderInfo>>,
        new_infos: vector<Option<HolderInfo>>,
    ): address {
        let infos_ok = old_infos.length() == current_nodes.length() && new_infos.length() == new_nodes.length();
        assert!(infos_ok, error::invalid_argument(E_INVALID_HOLDER_INFOS));
        let current_threshold = pq_vss::derived_threshold(current_nodes.length());
        let new_threshold = pq_vss::derived_threshold(new_nodes.length());

        let caller_addr = caller.address_of();
        let object_ref = object::create_sticky_object(caller_addr);
        let object_signer = object_ref.generate_signer();
        let extend_ref = object_ref.generate_extend_ref();
        let session_addr = object_ref.address_from_constructor_ref();
        move_to(&object_signer, Session {
            caller: caller_addr,
            original_session: secret_usage::secret_keypair_id(&secret),
            previous_session: secret_usage::secret_session(&secret),
            old_epoch_change,
            expected_usage: secret_usage::secret_expected_usage(&secret),
            note: secret_usage::secret_note(&secret),
            current_nodes,
            current_threshold,
            new_nodes,
            new_threshold,
            state_code: STATE__START_VSSS,
            vss_sessions: vector[],
            q_rho: vector[],
            new_holder_digests: vector[],
            agreed_digest: vector[],
            epoch_change,
            old_infos,
            new_infos,
            vss_start_micros: 0,
            opening_deadline_micros: 0,
        });
        move_to(&object_signer, SignerStore { extend_ref });
        event::emit(SessionCreated { session_addr });
        session_addr
    }

    /// Anyone can create the next dual session or close a phase at its deadline.
    /// In particular, a silent new committee cannot block the timeout decision.
    public fun touch(session_addr: address) {
        let session = &mut Session[session_addr];
        if (session.state_code == STATE__START_VSSS) {
            let idx = session.vss_sessions.length();
            if (idx >= session.current_nodes.length()) {
                session.state_code = STATE__VSS_IN_PROGRESS;
                session.vss_start_micros = timestamp::now_microseconds();
                return;
            };
            let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
            let infos = session.old_infos;
            infos.append(session.new_infos);
            let vss_addr = pq_vss::new_dual_session(
                &caller, session.current_nodes[idx], session.current_nodes, session.new_nodes, infos,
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
                session.opening_deadline_micros = timestamp::now_microseconds() + OPENING_WINDOW_MICROS;
                session.state_code = STATE__AWAIT_DIGESTS;
                event::emit(MaskDealersFrozen { session_addr, q_rho });
            } else {
                session.state_code = STATE__FAIL;
            }
        } else if (session.state_code == STATE__AWAIT_DIGESTS
            && timestamp::now_microseconds() >= session.opening_deadline_micros) {
            let n = session.new_nodes.length();
            let quorum = n - pq_vss::derived_fault_bound(n);
            let digests = &session.new_holder_digests;
            let (found, index) = digests.find(|d| {
                !d.is_empty() && count_equal(digests, d) >= quorum
            });
            if (found) {
                let agreed = digests[index];
                finish(session_addr, session, agreed);
            } else {
                session.state_code = STATE__FAIL;
            }
        }
    }

    /// New holder ACK: "I decoded x, persisted s'_k and erased x". `digest` is the opaque 32-byte
    /// opening digest of pilvi SPEC.md §10.5 (see module docs). One post per new holder.
    /// A late transaction cannot change the outcome even if touch has not run yet.
    public entry fun on_new_holder_digest(new_holder: &signer, session_addr: address, digest: vector<u8>) {
        let session = &mut Session[session_addr];
        assert!(session.state_code == STATE__AWAIT_DIGESTS, error::invalid_state(E_WRONG_STATE));
        assert!(timestamp::now_microseconds() < session.opening_deadline_micros,
            error::invalid_state(E_OPENING_WINDOW_CLOSED));
        assert!(digest.length() == DIGEST_BYTES, error::invalid_argument(E_INVALID_DIGEST));
        let (found, k) = session.new_nodes.index_of(&new_holder.address_of());
        assert!(found, error::permission_denied(E_NOT_A_NEW_HOLDER));
        assert!(session.new_holder_digests[k].is_empty(), error::invalid_state(E_ALREADY_POSTED));
        session.new_holder_digests[k] = digest;
        if (session.new_holder_digests.all(|d| *d == digest)) {
            finish(session_addr, session, digest);
        }
    }

    fun finish(session_addr: address, session: &mut Session, digest: vector<u8>) {
        session.agreed_digest = digest;
        session.state_code = STATE__DONE;
        event::emit(SessionCompleted { session_addr });
    }

    fun count_equal(digests: &vector<vector<u8>>, d: &vector<u8>): u64 {
        let c = 0;
        digests.for_each_ref(|e| if (e == d) c += 1);
        c
    }

    /// Creator only. Abandons an unfinished DKR: FAIL, and every dual session still open is
    /// cancelled. No-op on a DONE or failed session.
    public fun cancel(caller: &signer, session_addr: address) {
        let session = &mut Session[session_addr];
        assert!(session.caller == caller.address_of(), error::permission_denied(E_ONLY_CALLER_CAN_DO_THIS));
        if (session.state_code == STATE__DONE || session.state_code == STATE__FAIL) return;
        session.state_code = STATE__FAIL;
        let signer = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
        session.vss_sessions.for_each_ref(|v| pq_vss::cancel(&signer, *v));
    }

    entry fun touch_entry(session_addr: address) {
        touch(session_addr);
    }

    public fun is_session(addr: address): bool {
        exists<Session>(addr)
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

    /// The secret a completed session holds: keypair_id `original_session`, produced by this
    /// session.
    public fun secret_of(session_addr: address): Secret {
        let s = &Session[session_addr];
        assert!(s.state_code == STATE__DONE, error::invalid_state(E_SESSION_NOT_COMPLETED));
        secret_usage::new_secret(s.original_session, session_addr, s.expected_usage, s.note)
    }

    /// (vss_sessions, Q_rho (ascending dealer indices), agreed digest) of a completed session.
    public fun result(session_addr: address): (vector<address>, vector<u64>, vector<u8>) {
        let s = &Session[session_addr];
        assert!(s.state_code == STATE__DONE, error::invalid_state(E_SESSION_NOT_COMPLETED));
        (s.vss_sessions, s.q_rho, s.agreed_digest)
    }

    #[view]
    /// Q_rho (indices into the dual VSS sessions / old nodes, ascending). Empty until frozen.
    /// Old holders read it to compute rho_i before the session is DONE.
    public fun q_rho(session_addr: address): vector<u64> {
        Session[session_addr].q_rho
    }

    #[view]
    public fun get_session_bcs(session_addr: address): vector<u8> {
        bcs::to_bytes(&Session[session_addr])
    }

    #[test_only]
    public fun vss_sessions_for_testing(session_addr: address): vector<address> {
        Session[session_addr].vss_sessions
    }

    #[test_only]
    public fun state_code_for_testing(session_addr: address): u8 {
        Session[session_addr].state_code
    }

    #[test_only]
    public fun state_await_digests(): u8 { STATE__AWAIT_DIGESTS }

    #[test_only]
    public fun opening_deadline_for_testing(session_addr: address): u64 {
        Session[session_addr].opening_deadline_micros
    }

    #[test_only]
    public fun vss_start_micros_for_testing(session_addr: address): u64 {
        Session[session_addr].vss_start_micros
    }
}
