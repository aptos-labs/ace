// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::epoch_change_test_utils {
    use std::option::{Option, some};
    use std::signer::address_of;
    use std::string::utf8;
    use std::vector::range;
    use aptos_framework::timestamp;
    use ace_core::worker_config;
    use ace::epoch_change;
    use ace::epoch_state;
    use ace::pq_dkg;
    use ace::pq_vss::{Self, HolderInfo};
    use ace::secret_usage::{Self, Secret, SecretRequest};

    public fun setup(framework: &signer) {
        timestamp::set_time_has_started_for_testing(framework);
    }

    /// An attempt from `cur` (holding `secrets` under `old_epoch_change`) to `nxt`: the version's
    /// current epoch is set to that first (`caller` is unused: the version creates the attempt).
    public fun new_attempt(
        _caller: &signer, cur: vector<address>, nxt: vector<address>, duration_micros: u64,
        old_epoch_change: address, secrets: vector<Secret>, requests: vector<SecretRequest>,
    ): address {
        epoch_state::set_for_testing(cur, old_epoch_change, secrets);
        epoch_change::new_attempt(std::option::none(), @ace, nxt, duration_micros, secrets, requests)
    }

    /// ws[i] registers its endpoint "http://n" and (key tweak i) with attempt `ec`, for each i in `idx`.
    public fun register(ws: &vector<signer>, idx: vector<u64>, ec: address) {
        idx.for_each(|i| {
            worker_config::register_endpoints(&ws[i], std::string::utf8(b"http://n"), std::string::utf8(b"http://p"));
            epoch_change::register(&ws[i], ec, epoch_change::test_reg_data((i as u8)));
        });
    }

    public fun addrs(ws: &vector<signer>, from: u64, to: u64): vector<address> {
        range(from, to).map(|i| address_of(&ws[i]))
    }

    public fun request(): SecretRequest {
        secret_usage::new_request(secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"))
    }

    /// What `register` made the chain hold for ws[i]: `some(info)` for each `i` in `idx`.
    public fun infos(idx: vector<u64>): vector<Option<HolderInfo>> {
        idx.map(|i| some(pq_vss::test_holder_info((i as u8))))
    }

    /// A completed pq_dkg among `nodes` (= ws[0..n)) with a key for every node, under attempt
    /// `ec`: every dealer completes and every holder ACKs, so it finishes at once.
    public fun completed_secret(framework: &signer, ws: &vector<signer>, nodes: vector<address>, ec: address): Secret {
        let n = nodes.length();
        let dkg = pq_dkg::new_session(
            framework, nodes, secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"), ec, pq_vss::test_holder_infos(n),
        );
        range(0, n + 1).for_each(|_| pq_dkg::touch(dkg));
        let vss = pq_dkg::vss_sessions_for_testing(dkg);
        range(0, n).for_each(|i| pq_vss::deal_and_ack_for_testing(&ws[i], vss[i], ws));
        pq_dkg::touch(dkg);
        pq_dkg::ack_all_for_testing(ws, dkg);
        pq_dkg::secret_of(dkg)
    }

    /// Touch until the session has left AWAIT_KEYS and created every sub-session.
    public fun create_subsessions(ec: address) {
        let i = 0;
        while (!epoch_change::subsessions_created_for_testing(ec) && i < 50) {
            epoch_change::touch(ec);
            i += 1;
        };
        assert!(epoch_change::subsessions_created_for_testing(ec), 901);
    }

    public fun dkg_at(ec: address, i: u64): address {
        let (_, dkgs) = epoch_change::subsessions_for_testing(ec);
        dkgs[i]
    }

    public fun dkr_at(ec: address, i: u64): address {
        let (dkrs, _) = epoch_change::subsessions_for_testing(ec);
        dkrs[i]
    }

    /// Dummy dealing; holders 0..2 ACK (3 of 4, within f = 1); after the ACK window the dealer
    /// uploads a z that does not match z_hash, which moves the VSS session to FAILED.
    public fun fail_dealer(dealer: &signer, vss: address, ws: &vector<signer>) {
        pq_vss::deal_dummy_for_testing(dealer, vss);
        range(0, 3).for_each(|i| pq_vss::on_share_holder_ack(&ws[i], vss));
        pq_vss::pass_ack_window_for_testing();
        let bad = range(0, 2).map(|_| ace::pq_rq::test_element(7));
        pq_vss::upload_z_for_testing(dealer, vss, 0, bad);
        assert!(pq_vss::failed(vss), 902);
    }
}
