// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::network_test_utils {
    use std::option::{Self, Option};
    use std::signer::address_of;
    use std::string::{String, utf8};
    use std::vector::range;
    use aptos_framework::account::create_signer_for_test;
    use aptos_framework::timestamp;
    use ace::epoch_change;
    use ace::epoch_spec;
    use ace::handoff;
    use ace::network;
    use ace::pke::{Self, EncryptionKey};
    use ace::pq_dkg;
    use ace::pq_dkr;
    use ace::pq_recon;
    use ace::pq_vss;
    use ace::secret_usage::{Self, Secret, SecretRequest};
    use ace::voting;
    use ace_core::core;
    use ace_core::worker_config;

    public fun addrs(ws: &vector<signer>): vector<address> {
        ws.map_ref(|w| address_of(w))
    }

    /// "http://n0", "http://n1", ... (what node i registers in `complete_attempt`).
    public fun endpoint(i: u64): String {
        let e = utf8(b"http://n");
        e.append(std::string_utils::to_string(&i));
        e
    }

    /// `some(endpoint(0))`, ..., `some(endpoint(n - 1))`.
    public fun endpoints(n: u64): vector<Option<String>> {
        range(0, n).map(|i| option::some(endpoint(i)))
    }

    /// The genesis handoff for `nodes`: epoch 0, starting now, no epoch change, no secrets.
    public fun genesis_handoff(nodes: vector<address>, duration_secs: u64): vector<u8> {
        let n = nodes.length();
        let keys: vector<Option<EncryptionKey>> = range(0, n).map(|_| option::none());
        handoff::to_bcs(&handoff::new_v1(
            0, timestamp::now_microseconds(), duration_secs * 1_000_000, nodes, endpoints(n), @0x0, keys,
            @0x0, vector[],
        ))
    }

    /// The core points at this version with `handoff_bytes`; the version is published but not
    /// activated.
    public fun publish(handoff_bytes: vector<u8>) {
        core::initialize(&create_signer_for_test(@ace_core), @ace, handoff_bytes);
        network::init_for_testing();
    }

    /// Starts the clock, publishes with the genesis handoff for `ws` and activates.
    public fun start(framework: &signer, ws: &vector<signer>, duration_secs: u64) {
        timestamp::set_time_has_started_for_testing(framework);
        publish(genesis_handoff(addrs(ws), duration_secs));
        network::activate();
    }

    public fun request(): SecretRequest {
        secret_usage::new_request(secret_usage::usage_pilvi_dprf_13824_q318(), utf8(b"pq"))
    }

    public fun spec_bcs(
        version: address, nodes: vector<address>, secs: u64, retain: vector<address>, new_secrets: vector<SecretRequest>,
    ): vector<u8> {
        std::bcs::to_bytes(&epoch_spec::new_v1_for_testing(version, nodes, secs, retain, new_secrets))
    }

    /// ws[proposer] proposes `spec` for the current epoch; then the next nodes vote until
    /// `votes` votes (the proposer's included) are in.
    public fun propose(ws: &vector<signer>, proposer: u64, sb: vector<u8>, votes: u64) {
        let (epoch, _, _, _, _, _) = network::state_for_testing();
        network::new_proposal(&ws[proposer], sb, utf8(b""), epoch);
        let (session, _) = network::proposal_for_testing(proposer);
        let i = 1;
        while (i < votes) {
            voting::vote(&ws[(proposer + i) % ws.length()], session);
            i += 1;
        };
    }

    public fun running_attempt(): address {
        let (_, _, _, _, _, running) = network::state_for_testing();
        running
    }

    fun signer_of(ws: &vector<signer>, a: address): &signer {
        let (found, i) = ws.find(|w| address_of(w) == a);
        assert!(found, 990);
        &ws[i]
    }

    /// Drives the running attempt to DONE and applies it with `network::touch`: every holder
    /// ws[i] registers (key tweak i, `endpoint(i)`), every dealer deals and is ACKed, every new
    /// holder posts the same digest. `ws` holds the signers of both committees.
    public fun complete_attempt(ws: &vector<signer>) {
        let ec = running_attempt();
        range(0, ws.length()).for_each(|i| {
            let w = &ws[i];
            if (epoch_change::must_register(ec, address_of(w))) {
                worker_config::register_endpoints(w, endpoint(i), endpoint(i));
                epoch_change::register(w, ec, pke::test_xwing_ek_bytes((i as u8)));
            }
        });
        let i = 0;
        while (!epoch_change::subsessions_created_for_testing(ec) && i < 50) {
            network::touch();
            i += 1;
        };
        let (dkrs, dkgs) = epoch_change::subsessions_for_testing(ec);
        dkgs.for_each(|g| complete_dkg(ws, g));
        let nxt = epoch_change::nxt_nodes(ec);
        dkrs.for_each(|r| complete_dkr(ws, r, &nxt));
        network::touch();
    }

    fun complete_dkg(ws: &vector<signer>, dkg: address) {
        range(0, 21).for_each(|_| pq_dkg::touch(dkg));
        pq_dkg::vss_sessions_for_testing(dkg).for_each(|v| {
            pq_vss::deal_and_ack_for_testing(signer_of(ws, pq_vss::dealer_of(v)), v, ws);
        });
        pq_dkg::touch(dkg);
        pq_dkg::ack_all_for_testing(ws, dkg);
        assert!(pq_dkg::completed(dkg), 991);
    }

    fun complete_dkr(ws: &vector<signer>, dkr: address, new_holders: &vector<address>) {
        range(0, 21).for_each(|_| pq_dkr::touch(dkr));
        pq_dkr::vss_sessions_for_testing(dkr).for_each(|v| {
            pq_vss::deal_and_ack_for_testing(signer_of(ws, pq_vss::dealer_of(v)), v, ws);
        });
        pq_dkr::touch(dkr);
        // The old holders agree on the masked secret, then the new holders ACK.
        let recon = pq_dkr::recon_session(dkr);
        let hash = std::hash::sha3_256(b"x");
        pq_dkr::current_nodes_for_testing(dkr).for_each_ref(|h| {
            if (!pq_recon::completed(recon)) pq_recon::vote(signer_of(ws, *h), recon, hash);
        });
        pq_dkr::touch(dkr);
        new_holders.for_each_ref(|h| {
            if (!pq_dkr::completed(dkr)) pq_dkr::on_new_holder_ack(signer_of(ws, *h), dkr);
        });
        assert!(pq_dkr::completed(dkr), 992);
    }

    public fun keypair_ids(secrets: &vector<Secret>): vector<address> {
        secrets.map_ref(|s| secret_usage::secret_keypair_id(s))
    }
}
