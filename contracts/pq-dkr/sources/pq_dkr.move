// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Post-quantum DKR (resharing) for Pilvi dPRF secrets, by mask-and-open resharing ("Option C";
/// see docs/auditor/protocols.md §6.4). No old holder deals its own share, so there is no
/// constant term to check.
///
/// Flow (n, t, f: old committee; n', t', f': new committee; all thresholds derived, f = t - 1):
/// 1. DUAL_GEN_MASK. `touch` creates one dual `pq_vss` session per call, one per old holder j
///    (`current_nodes[j]` deals it; `pq_vss::new_dual_session`, old segment = `current_nodes`,
///    new segment = `new_nodes`; one transaction cannot create them all: at n = n' = 10 that
///    already costs 1.3M gas units, and at 20 it exceeds the execution limit): a fresh uniform
///    mask rho_j, shared with the
///    old code (a_j, degree <= t-1) and the new code (b_j, degree <= t'-1), a_j(0) = b_j(0). The
///    joint-code Π_LA enforces the shared constant. Every dual session carries, per holder in
///    either committee, the key and endpoint the holder is reached by (`pq_vss::HolderInfo`),
///    kept in `old_infos` / `new_infos`. A holder without a key gets no ciphertext, cannot ACK,
///    and is served by the reveal path, counting toward that segment's reveal cap. The dealing
///    phase over the n dual sessions closes by `pq_vss::dealing_phase_result`, the rule `pq_dkg`
///    uses too. It starts when the last dual session is created (`vss_start_micros`) and lasts at most
///    `pq_vss::dealing_phase_micros()`. Q_rho is frozen once at least n - f sessions succeeded
///    and none is still open, or at the deadline with at least n - f successes: Q_rho = every
///    successful session, by dealer index. Every session still open is cancelled in the same
///    transaction, so it accepts no more commits, ACKs, z uploads or reveals. Under synchrony
///    every honest dealer succeeds, so at least n - f do, and Q_rho holds every honest dealer. In
///    any case |Q_rho| >= n - f includes at least n - 2f >= f + 1 honest dealers. No chain
///    randomness.
/// 2. PUBLISH_MASKED_SECRET. The touch that freezes Q_rho creates a `pq_recon` session among the
///    old holders over the sharings `previous_session` (the share s_i) and the dual sessions of
///    Q_rho (the shares a_j(beta_i)): the old holders reconstruct x = r + rho, the secret masked by
///    rho = sum_{j in Q_rho} a_j(0), and vote for its hash (`pq_recon`). A touch that finds the
///    reconstruction DONE moves on; one that finds it FAILED fails the DKR.
/// 3. AWAIT_NEW_HOLDER_ACKS. The old holders that voted for the agreed hash serve x to the new
///    holders, which check it against the hash on chain (it is public from then on). New holder
///    k sets s'_k = x - sum_{j in Q_rho} b_j(beta'_k), persists s'_k, erases x and its shares of
///    the masks, and calls `on_new_holder_ack`. The old holders stop serving x when the session
///    ends, so a new holder that has not finished by then gets no share from this DKR. Only
///    unanimity ends the window early, so that a slow honest new holder is not left out: the
///    session is DONE once all n' new holders acked, or, `NEW_HOLDER_ACK_WINDOW_MICROS` after
///    entering this state, if at least n' - f' did; otherwise FAIL.
///
/// FAIL if fewer than n - f dual sessions can succeed, if a phase misses its quorum at its
/// deadline, or if the epoch change cancels an unfinished DKR.
///
/// The chain never sees a share or x; it only orders the dealings, counts votes and acks.
module ace::pq_dkr {
    use std::bcs;
    use std::error;
    use std::option::Option;
    use std::string::String;
    use std::vector::range;
    use aptos_framework::event;
    use aptos_framework::object::{Self, ExtendRef};
    use aptos_framework::timestamp;
    use ace::pq_recon;
    use ace::pq_vss::{Self, HolderInfo};
    use ace::secret_usage::{Self, Secret};

    const E_SESSION_NOT_COMPLETED: u64 = 2;
    const E_WRONG_STATE: u64 = 3;
    const E_NOT_A_NEW_HOLDER: u64 = 4;
    const E_ALREADY_ACKED: u64 = 5;
    const E_ONLY_CALLER_CAN_DO_THIS: u64 = 8;
    const E_ACK_WINDOW_CLOSED: u64 = 9;
    /// `old_infos` / `new_infos` do not have one entry per node.
    const E_INVALID_HOLDER_INFOS: u64 = 10;

    /// The dual VSS sessions are created, one per touch, and the dealing phase runs until Q_rho
    /// is frozen.
    const STATE__DUAL_GEN_MASK: u8 = 1;
    /// Numbered like in pq_dkg, so DONE and FAIL keep their codes.
    const STATE__DONE: u8 = 2;
    const STATE__FAIL: u8 = 3;
    /// Q_rho is frozen; the old holders reconstruct the masked secret (`pq_recon`).
    const STATE__PUBLISH_MASKED_SECRET: u8 = 4;
    /// The masked secret is public; the new holders derive their shares and ACK.
    const STATE__AWAIT_NEW_HOLDER_ACKS: u8 = 5;

    /// Five minutes for the new holders to fetch x, persist their shares and ACK.
    const NEW_HOLDER_ACK_WINDOW_MICROS: u64 = 300_000_000;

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
        /// The `pq_recon` session of the old holders. `@0x0` until Q_rho is frozen.
        recon_session: address,
        /// new_holder_acks[k]: new_nodes[k] ACKed. Empty until the masked secret is public, then
        /// new_nodes.length() entries.
        new_holder_acks: vector<bool>,
        /// The epoch-change id of the attempt.
        epoch_change: address,
        /// old_infos[i]: the key and endpoint every dual session uses for current_nodes[i]
        /// (`none`: no key).
        old_infos: vector<Option<HolderInfo>>,
        /// new_infos[k]: the same for new_nodes[k].
        new_infos: vector<Option<HolderInfo>>,
        /// Block timestamp at which the last dual session was created: the start of the dealing
        /// phase, whose deadline is `vss_start_micros + pq_vss::dealing_phase_micros()`. 0 before.
        vss_start_micros: u64,
        /// Exclusive deadline for the new holders' ACKs. Zero until the masked secret is public.
        ack_deadline_micros: u64,
    }

    struct SignerStore has key {
        extend_ref: ExtendRef,
    }

    #[event]
    struct SessionCreated has drop, store {
        session_addr: address,
    }

    #[event]
    /// Q_rho was frozen; the old holders now reconstruct the masked secret (`recon_session`).
    struct MaskDealersFrozen has drop, store {
        session_addr: address,
        q_rho: vector<u64>,
        recon_session: address,
    }

    #[event]
    /// The masked secret is public: the new holders can derive their shares.
    struct MaskedSecretPublished has drop, store {
        session_addr: address,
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
    /// derived from the committee sizes. The dual sessions, created by `touch`, carry `old_infos`
    /// (one per current node) and `new_infos` (one per new node); see module docs.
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
            state_code: STATE__DUAL_GEN_MASK,
            vss_sessions: vector[],
            q_rho: vector[],
            recon_session: @0x0,
            new_holder_acks: vector[],
            epoch_change,
            old_infos,
            new_infos,
            vss_start_micros: 0,
            ack_deadline_micros: 0,
        });
        move_to(&object_signer, SignerStore { extend_ref });
        event::emit(SessionCreated { session_addr });
        session_addr
    }

    /// Anyone can close a phase at its deadline or move to the next phase once its condition
    /// holds. In particular, a silent committee cannot block the timeout decision.
    public fun touch(session_addr: address) {
        let session = &mut Session[session_addr];
        if (session.state_code == STATE__DUAL_GEN_MASK) {
            touch_dual_gen_mask(session_addr, session);
        } else if (session.state_code == STATE__PUBLISH_MASKED_SECRET) {
            touch_publish_masked_secret(session_addr, session);
        } else if (session.state_code == STATE__AWAIT_NEW_HOLDER_ACKS
            && timestamp::now_microseconds() >= session.ack_deadline_micros) {
            let n = session.new_nodes.length();
            if (acked_count(session) >= n - pq_vss::derived_fault_bound(n)) {
                session.state_code = STATE__DONE;
                event::emit(SessionCompleted { session_addr });
            } else {
                session.state_code = STATE__FAIL;
            }
        }
    }

    fun touch_dual_gen_mask(session_addr: address, session: &mut Session) {
        let idx = session.vss_sessions.length();
        if (idx < session.current_nodes.length()) {
            let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
            let infos = session.old_infos;
            infos.append(session.new_infos);
            let vss_addr = pq_vss::new_dual_session(
                &caller, session.current_nodes[idx], session.current_nodes, session.new_nodes, infos,
            );
            session.vss_sessions.push_back(vss_addr);
            if (session.vss_sessions.length() == session.current_nodes.length()) {
                session.vss_start_micros = timestamp::now_microseconds();
            };
            return;
        };
        let vss = session.vss_sessions;
        let (done, fail) = pq_vss::dealing_phase_result(&vss, session.vss_start_micros);
        if (!done && !fail) return;
        // The phase is over: every session still open is cancelled (no-op on finished ones).
        let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
        vss.for_each_ref(|v| pq_vss::cancel(&caller, *v));
        if (!done) {
            session.state_code = STATE__FAIL;
            return;
        };
        let q_rho = range(0, vss.length()).filter(|j| pq_vss::completed(vss[*j]));
        // The old holders reconstruct s + rho: their shares of the previous output and of every
        // mask in Q_rho.
        let sources = vector[session.previous_session];
        q_rho.for_each_ref(|j| sources.push_back(vss[*j]));
        let recon = pq_recon::new_session(&caller, session.current_nodes, sources, session.old_infos);
        session.q_rho = q_rho;
        session.recon_session = recon;
        session.state_code = STATE__PUBLISH_MASKED_SECRET;
        event::emit(MaskDealersFrozen { session_addr, q_rho, recon_session: recon });
    }

    fun touch_publish_masked_secret(session_addr: address, session: &mut Session) {
        pq_recon::touch(session.recon_session);
        if (pq_recon::failed(session.recon_session)) {
            session.state_code = STATE__FAIL;
        } else if (pq_recon::completed(session.recon_session)) {
            session.new_holder_acks = session.new_nodes.map_ref(|_| false);
            session.ack_deadline_micros = timestamp::now_microseconds() + NEW_HOLDER_ACK_WINDOW_MICROS;
            session.state_code = STATE__AWAIT_NEW_HOLDER_ACKS;
            event::emit(MaskedSecretPublished { session_addr });
        }
    }

    /// New holder ACK: "I derived s'_k from the public masked secret, persisted it and erased
    /// what it was derived from". One ACK per new holder, strictly before the deadline. The
    /// session is DONE once all new holders ACKed; at the deadline `touch` decides with the ACKs
    /// before it (n' - f' suffice). A late transaction cannot change the outcome even if touch
    /// has not run yet.
    public entry fun on_new_holder_ack(new_holder: &signer, session_addr: address) {
        let session = &mut Session[session_addr];
        assert!(session.state_code == STATE__AWAIT_NEW_HOLDER_ACKS, error::invalid_state(E_WRONG_STATE));
        assert!(timestamp::now_microseconds() < session.ack_deadline_micros,
            error::invalid_state(E_ACK_WINDOW_CLOSED));
        let (found, k) = session.new_nodes.index_of(&new_holder.address_of());
        assert!(found, error::permission_denied(E_NOT_A_NEW_HOLDER));
        assert!(!session.new_holder_acks[k], error::invalid_state(E_ALREADY_ACKED));
        session.new_holder_acks[k] = true;
        if (acked_count(session) == session.new_nodes.length()) {
            session.state_code = STATE__DONE;
            event::emit(SessionCompleted { session_addr });
        }
    }

    fun acked_count(session: &Session): u64 {
        let c = 0;
        session.new_holder_acks.for_each_ref(|a| if (*a) c += 1);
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

    /// (vss_sessions, Q_rho (ascending dealer indices), recon session) of a completed session.
    public fun result(session_addr: address): (vector<address>, vector<u64>, address) {
        let s = &Session[session_addr];
        assert!(s.state_code == STATE__DONE, error::invalid_state(E_SESSION_NOT_COMPLETED));
        (s.vss_sessions, s.q_rho, s.recon_session)
    }

    #[view]
    /// Q_rho (indices into the dual VSS sessions / old nodes, ascending). Empty until frozen.
    public fun q_rho(session_addr: address): vector<u64> {
        Session[session_addr].q_rho
    }

    #[view]
    /// The `pq_recon` session of the old holders. `@0x0` until Q_rho is frozen.
    public fun recon_session(session_addr: address): address {
        Session[session_addr].recon_session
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
    public fun current_nodes_for_testing(session_addr: address): vector<address> {
        Session[session_addr].current_nodes
    }

    #[test_only]
    public fun state_code_for_testing(session_addr: address): u8 {
        Session[session_addr].state_code
    }

    #[test_only]
    public fun state_publish_masked_secret(): u8 { STATE__PUBLISH_MASKED_SECRET }

    #[test_only]
    public fun state_await_new_holder_acks(): u8 { STATE__AWAIT_NEW_HOLDER_ACKS }

    #[test_only]
    public fun ack_deadline_for_testing(session_addr: address): u64 {
        Session[session_addr].ack_deadline_micros
    }

    #[test_only]
    public fun vss_start_micros_for_testing(session_addr: address): u64 {
        Session[session_addr].vss_start_micros
    }
}
