module ace::epoch_change {
    use ace::dkr;
    use aptos_framework::object::{Self, ExtendRef};
    use ace::dkg;
    use ace::group;
    use ace::pq_dkg;
    use ace::pq_dkr;
    use ace::secret_usage;
    use std::error;

    const E_SESSION_NOT_COMPLETED: u64 = 1;

    const STATE__START_DKRS: u8 = 0;
    const STATE__START_DKGS: u8 = 1;
    const STATE__AWAIT_SUBSESSION_COMPLETION: u8 = 2;
    const STATE__DONE: u8 = 3;

    struct Session has key {
        caller: address,
        cur_nodes: vector<address>,
        cur_threshold: u64,
        nxt_nodes: vector<address>,
        nxt_threshold: u64,
        nxt_epoch_duration_micros: u64,
        secrets_to_reshare: vector<address>,
        new_secret_requests: vector<secret_usage::SecretRequest>,
        state_code: u8,
        dkgs: vector<address>,
        dkrs: vector<address>,
    }

    struct SignerStore has key {
        extend_ref: ExtendRef,
    }

    #[lint::allow_unsafe_randomness]
    public fun new_session(
        caller: &signer,
        cur_nodes: vector<address>,
        cur_threshold: u64,
        nxt_nodes: vector<address>,
        nxt_threshold: u64,
        nxt_epoch_duration_micros: u64,
        secrets_to_reshare: vector<address>,
        new_secret_requests: vector<secret_usage::SecretRequest>,
    ): address {
        new_secret_requests.for_each_ref(|request| {
            secret_usage::validate_request(request);
        });

        let caller_addr = caller.address_of();
        let object_ref = object::create_sticky_object(caller_addr);
        let object_signer = object_ref.generate_signer();
        let extend_ref = object_ref.generate_extend_ref();
        let session_addr = object_ref.address_from_constructor_ref();

        let session = Session {
            caller: caller_addr,
            cur_nodes,
            cur_threshold,
            nxt_nodes,
            nxt_threshold,
            nxt_epoch_duration_micros,
            secrets_to_reshare,
            new_secret_requests,
            state_code: STATE__START_DKRS,
            dkgs: vector[],
            dkrs: vector[],
        };

        move_to(&object_signer, session);
        move_to(&object_signer, SignerStore {
            extend_ref,
        });

        session_addr
    }

    #[randomness]
    entry fun touch(session_addr: address) {
        let session = &mut Session[session_addr];
        if (session.state_code == STATE__START_DKRS) {
            let idx = session.dkrs.length();
            if (idx >= session.secrets_to_reshare.length()) {
                session.state_code = STATE__START_DKGS;
                return;
            };
            let signer_store = &SignerStore[session_addr];
            let caller = signer_store.extend_ref.generate_signer_for_extending();
            let secret = session.secrets_to_reshare[idx];
            let dkr = if (is_pq_secret(secret)) {
                // PQ secrets derive their threshold from nxt_nodes and ignore nxt_threshold.
                pq_dkr::new_session(&caller, secret, session.nxt_nodes)
            } else {
                dkr::new_session(&caller, secret, session.nxt_nodes, session.nxt_threshold)
            };
            session.dkrs.push_back(dkr);
        } else if (session.state_code == STATE__START_DKGS) {
            let idx = session.dkgs.length();
            if (idx >= session.new_secret_requests.length()) {
                session.state_code = STATE__AWAIT_SUBSESSION_COMPLETION;
                return;
            };
            let signer_store = &SignerStore[session_addr];
            let caller = signer_store.extend_ref.generate_signer_for_extending();
            let request = &session.new_secret_requests[idx];
            let dkg = if (secret_usage::request_is_pq(request)) {
                // PQ secrets derive their threshold from nxt_nodes and ignore nxt_threshold.
                pq_dkg::new_session(
                    &caller,
                    session.nxt_nodes,
                    secret_usage::request_expected_usage(request),
                    secret_usage::request_note(request),
                )
            } else {
                let group_scheme = secret_usage::request_group_scheme(request);
                dkg::new_session(
                    &caller,
                    session.nxt_nodes,
                    session.nxt_threshold,
                    group::rand_element(group_scheme),
                    secret_usage::request_expected_usage(request),
                    secret_usage::request_note(request),
                )
            };
            session.dkgs.push_back(dkg);
        } else if (session.state_code == STATE__AWAIT_SUBSESSION_COMPLETION) {
            let all_dkr_completed = session.dkrs.all(|dkr| dkr::completed(*dkr) || pq_dkr::completed(*dkr));
            let all_dkg_completed = session.dkgs.all(|dkg| dkg::completed(*dkg) || pq_dkg::completed(*dkg));
            if (all_dkr_completed && all_dkg_completed) {
                session.state_code = STATE__DONE;
            }
        }
    }

    /// True iff `secret` (a current secret session address) is a post-quantum secret, i.e. its
    /// lineage is reshared by `pq_dkr` rather than `dkr`.
    public fun is_pq_secret(secret: address): bool {
        pq_dkg::is_session(secret) || pq_dkr::is_session(secret)
    }

    public fun completed(session_addr: address): bool {
        let session = &Session[session_addr];
        session.state_code == STATE__DONE
    }

    /// Returns (nxt_nodes, nxt_threshold) for external view composition (e.g. network::state_view_v0_bcs).
    public fun nxt_nodes_and_threshold(session_addr: address): (vector<address>, u64) {
        let session = &Session[session_addr];
        (session.nxt_nodes, session.nxt_threshold)
    }

    /// Assuming session is completed, returns:
    /// - new epoch nodes
    /// - new epoch threshold
    /// - new secrets
    /// - new epoch duration
    public fun results(session_addr: address): (vector<address>, u64, vector<address>, u64) {
        let session = &Session[session_addr];
        assert!(session.state_code == STATE__DONE, error::invalid_argument(E_SESSION_NOT_COMPLETED));
        let secrets = session.dkrs;
        secrets.append(session.dkgs);
        (session.nxt_nodes, session.nxt_threshold, secrets, session.nxt_epoch_duration_micros)
    }

    // ── Tests ────────────────────────────────────────────────────────────────

    #[test_only]
    use std::signer::address_of;
    #[test_only]
    use std::string::utf8;
    #[test_only]
    use std::vector::range;
    #[test_only]
    use ace::pq_share_key;
    #[test_only]
    use ace::pq_vss;

    #[test(framework = @0x1, ace = @0xcafe, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// A PQ secret request goes to pq_dkg (threshold derived, nxt_threshold ignored); resharing
    /// it goes to pq_dkr; the epoch change waits for both.
    fun test_epoch_change_dispatches_pq_secrets(
        framework: signer, ace: signer, a: signer, b: signer, c: signer, d: signer, e: signer,
    ) acquires Session, SignerStore {
        aptos_framework::timestamp::set_time_has_started_for_testing(&framework);
        aptos_framework::randomness::initialize_for_testing(&framework);
        let ws = vector[a, b, c, d, e];
        ws.for_each_ref(|w| pq_share_key::register(w, 1, pq_share_key::test_xwing_ek_bytes(1)));
        let all = ws.map_ref(|w| address_of(w));
        let four = range(0, 4).map(|i| all[i]);

        // Epoch change 1: create a PQ secret on 4 nodes. nxt_threshold = 3 is the BLS value.
        let request = secret_usage::new_request(secret_usage::usage_pilvi_dprf_12544_q318(), utf8(b"pq"));
        let ec1 = new_session(&ace, four, 3, four, 3, 60_000_000, vector[], vector[request]);
        touch(ec1); // no DKRs
        touch(ec1); // creates the pq_dkg
        touch(ec1); // -> AWAIT
        let pq = Session[ec1].dkgs[0];
        assert!(pq_dkg::is_session(pq) && !dkg::is_session(pq), 0);
        touch(ec1);
        assert!(!completed(ec1), 1);
        range(0, 5).for_each(|_| pq_dkg::touch(pq));
        let vss = pq_dkg::vss_sessions_for_testing(pq);
        assert!(pq_vss::threshold(vss[0]) == 2, 2); // derived from n = 4, not 3
        pq_vss::deal_and_ack_for_testing(&ws[0], vss[0], &ws);
        pq_vss::deal_and_ack_for_testing(&ws[1], vss[1], &ws);
        pq_dkg::touch(pq);
        touch(ec1);
        assert!(completed(ec1), 3);
        let (_, _, secrets, _) = results(ec1);
        assert!(secrets == vector[pq], 4);
        assert!(is_pq_secret(pq), 5);

        // Epoch change 2: reshare it to 5 nodes.
        let ec2 = new_session(&ace, four, 3, all, 3, 60_000_000, vector[pq], vector[]);
        touch(ec2); // creates the pq_dkr
        touch(ec2); // no more DKRs
        touch(ec2); // no DKGs -> AWAIT
        let pq2 = Session[ec2].dkrs[0];
        assert!(pq_dkr::is_session(pq2) && !dkr::completed(pq2), 6);
        range(0, 5).for_each(|_| pq_dkr::touch(pq2));
        let vss2 = pq_dkr::vss_sessions_for_testing(pq2);
        assert!(pq_vss::is_dual(vss2[0]), 10); // old 4 -> new 5
        pq_vss::deal_and_ack_for_testing(&ws[0], vss2[0], &ws);
        pq_vss::deal_and_ack_for_testing(&ws[3], vss2[3], &ws);
        pq_dkr::touch(pq2); // Q_rho = [0, 3] (t = 2 of the old committee); 1 and 2 cancelled
        assert!(pq_dkr::q_rho(pq2) == vector[0, 3], 11);
        touch(ec2);
        assert!(!completed(ec2), 7); // waiting for t' + f' = 3 matching new-holder digests
        let digest = std::hash::sha3_256(b"x");
        pq_dkr::on_new_holder_digest(&ws[4], pq2, digest);
        pq_dkr::on_new_holder_digest(&ws[1], pq2, digest);
        touch(ec2);
        assert!(!completed(ec2), 12);
        pq_dkr::on_new_holder_digest(&ws[2], pq2, digest);
        touch(ec2);
        assert!(completed(ec2), 8);
        let (nodes, threshold, secrets2, _) = results(ec2);
        assert!(nodes == all && threshold == 3 && secrets2 == vector[pq2], 9);
    }
}
