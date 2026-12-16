// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// Setup shared by the network tests in `tests/`.
module ace::network_test_utils {
    use std::bcs;
    use std::option::Option;
    use std::string;
    use std::vector::range;
    use aptos_framework::account;
    use aptos_framework::randomness;
    use aptos_framework::timestamp;
    use ace::network;
    use ace::worker_config;

    /// Epoch duration of every test network and proposal.
    const EPOCH_SECS: u64 = 60;

    public fun epoch_secs(): u64 {
        EPOCH_SECS
    }

    /// `n` workers, each with a registered PKE key.
    public fun workers(n: u64): vector<signer> {
        range(0, n).map(|i| {
            let addr = aptos_std::from_bcs::to_address(bcs::to_bytes(&((i as u256) + 0xa000)));
            let w = account::create_signer_for_test(addr);
            let ek = vector[1u8, 32u8];
            range(0, 32).for_each(|_| ek.push_back(7));
            worker_config::register_pke_enc_key(&w, ek);
            w
        })
    }

    public fun addrs(ws: &vector<signer>, n: u64): vector<address> {
        range(0, n).map(|i| ws[i].address_of())
    }

    #[lint::allow_unsafe_randomness]
    /// Clock and randomness, `total` workers, and epoch 0 (`start_initial_epoch_v1`) with the
    /// first `n` of them.
    public fun start(framework: &signer, ace: &signer, total: u64, n: u64): vector<signer> {
        timestamp::set_time_has_started_for_testing(framework);
        randomness::initialize_for_testing(framework);
        let ws = workers(total);
        network::start_initial_epoch_v1_for_testing(ace, addrs(&ws, n), EPOCH_SECS);
        ws
    }

    /// Proposal bytes with no secret and an empty description: the BCS of `ProposedEpochConfig`'s
    /// fields in order, `threshold` included iff given (`new_proposal`) and left out for
    /// `new_proposal_v1`.
    public fun proposal_bytes(nodes: vector<address>, threshold: Option<u64>, target_epoch: u64): vector<u8> {
        let bytes = bcs::to_bytes(&nodes);
        if (threshold.is_some()) bytes.append(bcs::to_bytes(threshold.borrow()));
        bytes.append(bcs::to_bytes(&(EPOCH_SECS * 1_000_000)));
        bytes.append(bcs::to_bytes(&vector<address>[])); // secrets_to_retain
        bytes.append(bcs::to_bytes(&vector<address>[])); // new_secrets (empty)
        bytes.append(bcs::to_bytes(&string::utf8(b""))); // description
        bytes.append(bcs::to_bytes(&target_epoch));
        bytes
    }

    /// (epoch, committee size, cur_threshold, running epoch change or `@0x0`).
    public fun state(): (u64, u64, u64, address) {
        let (epoch, nodes, threshold, running) = network::state_for_testing();
        (epoch, nodes.length(), threshold, running)
    }
}
