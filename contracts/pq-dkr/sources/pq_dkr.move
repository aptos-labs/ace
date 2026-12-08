// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Post-quantum DKR (resharing) for Pilvi dPRF secrets. See docs/proposals/pq-threshold-prf.md §6.
///
/// Every old share holder i deals one `ace::pq_vss` session toward the new committee with the
/// constraint g_i(0) = s_i and the new derived threshold t' (§3.4; the caller passes no
/// threshold). The new share is s'_k = sum_{i in Q'} lambda_i g_i(beta_k), computed off-chain,
/// with lambda_i the Lagrange-at-zero coefficients over the old points of the agreed t-subset Q'.
///
/// What this contract decides:
/// - Q: the VSS sessions completed at finalization. DKR waits for |Q| >= t + f of the old
///   committee (§6.3 safety bound for the constant-term check), which liveness allows because
///   n_old >= t + 2f.
/// - Q': the first t old holders in Q (`lagrange_set`), used for the new shares.
/// - `dual_code_seed`: 32 bytes of on-chain randomness, drawn after Q is fixed, from which the
///   §6.2 dual-code check vector u is derived.
///
/// ## §6.2 constant-term check: what is NOT on chain (gap)
///
/// v5 binds g_i(0) = s_i per dealer with a Pedersen equality proof. Hash commitments have no
/// homomorphism, so §6.2 replaces it with a dual-code (SCRAPE-style) check over all of Q:
/// sum_{i in Q} u_i g_i(0) = 0 for u in the dual of the old RS code, verified by new holders
/// publishing masked evaluations H(beta_k) + zeta(beta_k) that must interpolate to 0 at 0.
/// Only the randomness for u is implemented here. Not implemented, because the proposal does not
/// yet specify it precisely enough to build without inventing protocol:
/// - the zero-at-0 mask zeta ("jointly dealt"): no dealing/verification sub-protocol is given;
/// - the size problem: g_i(0) is in R_q^49, so publishing H(beta_k) literally is ~487 KB per new
///   holder (~10 MB per DKR at n' = 20); a compression (e.g. a random combination over the rank
///   with chain randomness) must be specified and proven;
/// - the on-chain interpolation check needs Lagrange coefficients at 0 over the new points
///   beta_k = X^(16k) in R_q, i.e. dense ring inversions/multiplications, unlike the reveal check
///   (rotations and scalar products only);
/// - what happens on failure (who is blamed, whether the DKR restarts with a smaller Q).
/// Until then a DKR reaching DONE does NOT prove that the reshared secret equals the old one;
/// a malicious old holder in Q' can shift r. See proposal §10 ("Needs proof").
module ace::pq_dkr {
    use std::bcs;
    use std::error;
    use std::signer::address_of;
    use std::string::String;
    use aptos_framework::event;
    use aptos_framework::object::{Self, ExtendRef};
    use aptos_framework::randomness;
    use ace::pq_dkg;
    use ace::pq_vss;
    use ace::secret_usage;

    const E_SECRET_SRC_NOT_COMPLETED: u64 = 1;
    const E_SESSION_NOT_COMPLETED: u64 = 2;

    /// VSS sessions are being created one per touch().
    const STATE__START_VSSS: u8 = 0;
    /// Waiting for at least t + f of the old holders' VSS sessions to complete.
    const STATE__VSS_IN_PROGRESS: u8 = 1;
    const STATE__DONE: u8 = 2;
    const STATE__FAIL: u8 = 3;

    const DUAL_CODE_SEED_BYTES: u64 = 32;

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
        /// vss_sessions[i] is dealt by current_nodes[i] toward new_nodes.
        vss_sessions: vector<address>,
        /// Q. Empty until DONE.
        qualified: vector<bool>,
        /// Q' (first current_threshold members of Q), used for Lagrange interpolation. Empty until DONE.
        lagrange_set: vector<bool>,
        /// Randomness for the §6.2 dual-code check vector. Empty until DONE.
        dual_code_seed: vector<u8>,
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

    /// Reshare the secret held after `previous_session` (a completed `pq_dkg` or `pq_dkr`
    /// session) to `new_nodes`. The new threshold is derived from `new_nodes.length()`.
    public fun new_session(caller: &signer, previous_session: address, new_nodes: vector<address>): address acquires Session {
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
            qualified: vector[],
            lagrange_set: vector[],
            dual_code_seed: vector[],
        });
        move_to(&object_signer, SignerStore { extend_ref });
        event::emit(SessionCreated { session_addr });
        session_addr
    }

    #[lint::allow_unsafe_randomness]
    /// Must run inside a `#[randomness]` entry transaction (finalization draws the dual-code seed).
    public fun touch(session_addr: address) acquires Session, SignerStore {
        let session = &mut Session[session_addr];
        if (session.state_code == STATE__START_VSSS) {
            let idx = session.vss_sessions.length();
            if (idx >= session.current_nodes.length()) {
                session.state_code = STATE__VSS_IN_PROGRESS;
                return;
            };
            let caller = SignerStore[session_addr].extend_ref.generate_signer_for_extending();
            let vss_addr = pq_vss::new_session(&caller, session.current_nodes[idx], session.new_nodes);
            session.vss_sessions.push_back(vss_addr);
        } else if (session.state_code == STATE__VSS_IN_PROGRESS) {
            let flags = session.vss_sessions.map_ref(|vss| pq_vss::completed(*vss));
            let num_done = flags.filter(|f| *f).length();
            let t = session.current_threshold;
            let f = t - 1;
            if (num_done >= t + f) {
                let in_lagrange = 0;
                session.lagrange_set = flags.map_ref(|q| {
                    let take = *q && in_lagrange < t;
                    if (take) in_lagrange += 1;
                    take
                });
                session.qualified = flags;
                session.dual_code_seed = randomness::bytes(DUAL_CODE_SEED_BYTES);
                session.state_code = STATE__DONE;
                event::emit(SessionCompleted { session_addr });
            }
        }
    }

    #[randomness]
    entry fun touch_entry(session_addr: address) acquires Session, SignerStore {
        touch(session_addr);
    }

    entry fun new_session_entry(caller: &signer, previous_session: address, new_nodes: vector<address>) acquires Session {
        new_session(caller, previous_session, new_nodes);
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

    /// (vss_sessions, qualified Q, lagrange_set Q', dual_code_seed) of a completed session.
    public fun result(session_addr: address): (vector<address>, vector<bool>, vector<bool>, vector<u8>) acquires Session {
        let s = &Session[session_addr];
        assert!(s.state_code == STATE__DONE, error::invalid_state(E_SESSION_NOT_COMPLETED));
        (s.vss_sessions, s.qualified, s.lagrange_set, s.dual_code_seed)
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

    #[test_only]
    public fun lagrange_set_for_testing(session_addr: address): vector<bool> acquires Session {
        Session[session_addr].lagrange_set
    }

    #[test_only]
    public fun vss_sessions_for_testing(session_addr: address): vector<address> acquires Session {
        Session[session_addr].vss_sessions
    }
}
