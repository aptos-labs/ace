// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Worker endpoints: the HTTP endpoint each worker serves requests and peer pulls on.
///
/// A worker registers (or changes) its own endpoint with a transaction signed by its account.
/// When a version takes over (`ace::network::activate`), the endpoints of the committee it is
/// handed are seeded here by the version itself, so a node carried over from the predecessor
/// needs no registration. Stored in one table at the version's address.
///
/// Post-quantum keys are not kept here: each worker has one X-Wing key per epoch change, in
/// `ace::pq_share_key`.
module ace::worker_config {
    use std::error;
    use std::signer::address_of;
    use std::string::{Self, String};
    use aptos_std::table::{Self, Table};
    use ace::live;

    /// An endpoint longer than `MAX_ENDPOINT_BYTES`, or empty.
    const E_BAD_ENDPOINT: u64 = 1;
    /// The worker has no endpoint.
    const E_NO_ENDPOINT: u64 = 2;

    const MAX_ENDPOINT_BYTES: u64 = 256;

    struct Endpoints has key {
        by_worker: Table<address, String>,
    }

    fun init_module(version: &signer) {
        move_to(version, Endpoints { by_worker: table::new() });
    }

    /// Register or change the caller's endpoint.
    public entry fun register_endpoint(worker: &signer, endpoint: String) acquires Endpoints {
        live::assert_live();
        set(address_of(worker), endpoint);
    }

    /// The version's own signer: record `worker`'s endpoint as handed over by the predecessor
    /// (or by the genesis handoff).
    public fun seed_endpoint(version: &signer, worker: address, endpoint: String) acquires Endpoints {
        live::assert_version_signer(version);
        set(worker, endpoint);
    }

    fun set(worker: address, endpoint: String) acquires Endpoints {
        let len = string::length(&endpoint);
        assert!(len > 0 && len <= MAX_ENDPOINT_BYTES, error::invalid_argument(E_BAD_ENDPOINT));
        Endpoints[@ace].by_worker.upsert(worker, endpoint);
    }

    #[view]
    public fun has_endpoint(worker: address): bool acquires Endpoints {
        Endpoints[@ace].by_worker.contains(worker)
    }

    #[view]
    /// The worker's endpoint. Aborts if it has none.
    public fun get_endpoint(worker: address): String acquires Endpoints {
        assert!(has_endpoint(worker), error::not_found(E_NO_ENDPOINT));
        *Endpoints[@ace].by_worker.borrow(worker)
    }

    #[test_only]
    public fun init_for_testing() {
        let version = aptos_framework::account::create_signer_for_test(@ace);
        if (!exists<Endpoints>(@ace)) init_module(&version);
    }

    #[test(worker = @0x123)]
    fun test_register_and_change(worker: &signer) acquires Endpoints {
        live::init_for_testing();
        init_for_testing();
        assert!(!has_endpoint(@0x123), 0);
        register_endpoint(worker, string::utf8(b"http://a"));
        assert!(get_endpoint(@0x123) == string::utf8(b"http://a"), 1);
        register_endpoint(worker, string::utf8(b"http://b"));
        assert!(get_endpoint(@0x123) == string::utf8(b"http://b"), 2);
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x10001, location = Self)]
    fun test_empty_endpoint_rejected(worker: &signer) acquires Endpoints {
        live::init_for_testing();
        init_for_testing();
        register_endpoint(worker, string::utf8(b""));
    }

    #[test(worker = @0x123)]
    #[expected_failure(abort_code = 0x30001, location = ace::live)]
    fun test_register_needs_live_version(worker: &signer) acquires Endpoints {
        init_for_testing();
        register_endpoint(worker, string::utf8(b"http://a"));
    }

    #[test(other = @0x123)]
    #[expected_failure(abort_code = 0x50002, location = ace::live)]
    fun test_seed_only_by_version(other: &signer) acquires Endpoints {
        live::init_for_testing();
        init_for_testing();
        seed_endpoint(other, @0x456, string::utf8(b"http://a"));
    }
}
