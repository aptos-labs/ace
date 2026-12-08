// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::pq_dkr_tests {
    use std::signer::address_of;
    use std::string::utf8;
    use std::vector::range;
    use aptos_framework::randomness;
    use aptos_framework::timestamp;
    use ace::pq_dkg;
    use ace::pq_dkr;
    use ace::pq_share_key;
    use ace::pq_vss;
    use ace::secret_usage;

    fun setup(framework: &signer, workers: &vector<signer>) {
        timestamp::set_time_has_started_for_testing(framework);
        randomness::initialize_for_testing(framework);
        workers.for_each_ref(|w| pq_share_key::register(w, 1, pq_share_key::test_xwing_ek_bytes(1)));
    }

    /// A completed pq_dkg among the first 4 of `ws`, every dealer qualified.
    fun completed_dkg(framework: &signer, ws: &vector<signer>): address {
        let old = range(0, 4).map(|i| address_of(&ws[i]));
        let dkg = pq_dkg::new_session(framework, old, secret_usage::usage_pilvi_dprf(), utf8(b"pq"));
        range(0, 5).for_each(|_| pq_dkg::touch(dkg));
        let vss = pq_dkg::vss_sessions_for_testing(dkg);
        range(0, 4).for_each(|i| pq_vss::deal_and_ack_for_testing(&ws[i], vss[i], ws));
        pq_dkg::touch(dkg);
        assert!(pq_dkg::completed(dkg), 1000);
        dkg
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    /// Old committee n = 4 (t = 2, f = 1) reshares to n' = 5 (t' = 2). DKR needs t + f = 3
    /// completed old dealers; dealer 1 never deals and is excluded.
    fun test_dkr_waits_for_t_plus_f_and_excludes(framework: signer, a: signer, b: signer, c: signer, d: signer, e: signer) {
        let ws = vector[a, b, c, d, e];
        setup(&framework, &ws);
        let dkg = completed_dkg(&framework, &ws);
        let new_nodes = ws.map_ref(|w| address_of(w));
        let dkr = pq_dkr::new_session(&framework, dkg, new_nodes);
        range(0, 5).for_each(|_| pq_dkr::touch(dkr));
        let vss = pq_dkr::vss_sessions_for_testing(dkr);
        assert!(vss.length() == 4, 0); // one per old holder
        assert!(pq_vss::threshold(vss[0]) == 2, 1); // derived from n' = 5

        pq_vss::deal_and_ack_for_testing(&ws[0], vss[0], &ws);
        pq_vss::deal_and_ack_for_testing(&ws[2], vss[2], &ws);
        pq_dkr::touch(dkr);
        assert!(!pq_dkr::completed(dkr), 2); // 2 < t + f = 3, although 2 >= t

        pq_vss::deal_and_ack_for_testing(&ws[3], vss[3], &ws);
        pq_dkr::touch(dkr);
        assert!(pq_dkr::completed(dkr), 3);
        let (sessions, qualified, lagrange_set, seed) = pq_dkr::result(dkr);
        assert!(sessions == vss, 4);
        assert!(qualified == vector[true, false, true, true], 5);
        assert!(lagrange_set == vector[true, false, true, false], 6);
        assert!(seed.length() == 32, 7);
        let (original, nodes, t) = pq_dkr::params_for_resharing(dkr);
        assert!(original == dkg && nodes == new_nodes && t == 2, 8);
        let (kid, scheme, _, _) = pq_dkr::keypair_id_scheme_usage_and_note(dkr);
        assert!(kid == dkg && scheme == secret_usage::group_scheme_none(), 9);

        // Chain a second DKR from the first one, shrinking back to 4 nodes.
        let dkr2 = pq_dkr::new_session(&framework, dkr, range(0, 4).map(|i| new_nodes[i]));
        range(0, 6).for_each(|_| pq_dkr::touch(dkr2));
        let vss2 = pq_dkr::vss_sessions_for_testing(dkr2);
        assert!(vss2.length() == 5, 10); // dealt by the 5 holders of dkr
        let (kid2, _, _, _) = pq_dkr::keypair_id_scheme_usage_and_note(dkr2);
        assert!(kid2 == dkg, 11);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4)]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_dkr)]
    fun test_dkr_requires_completed_source(framework: signer, a: signer, b: signer, c: signer, d: signer) {
        let ws = vector[a, b, c, d];
        setup(&framework, &ws);
        let nodes = ws.map_ref(|w| address_of(w));
        let dkg = pq_dkg::new_session(&framework, nodes, secret_usage::usage_pilvi_dprf(), utf8(b""));
        pq_dkr::new_session(&framework, dkg, nodes);
    }

    #[test(framework = @0x1, a = @0xa1, b = @0xa2, c = @0xa3, d = @0xa4, e = @0xa5)]
    #[expected_failure(abort_code = 0x10001, location = ace::pq_vss)]
    /// Resharing to 21 nodes is rejected (committee limit 20).
    fun test_dkr_rejects_committee_above_20(framework: signer, a: signer, b: signer, c: signer, d: signer, e: signer) {
        let ws = vector[a, b, c, d, e];
        setup(&framework, &ws);
        let dkg = completed_dkg(&framework, &ws);
        let nodes = range(0, 21).map(|i| aptos_std::from_bcs::to_address(std::bcs::to_bytes(&((i as u256) + 0x1000))));
        pq_dkr::new_session(&framework, dkg, nodes);
    }
}
