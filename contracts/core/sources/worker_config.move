// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// The endpoint a worker serves at: a long-term resource under the worker's account, kept in the
/// core so that it does not depend on which version of the packages runs the network. Nodes,
/// clients and the versions read it; only the worker writes it, and may change it at any time
/// (docs/auditor/protocols.md §6.5).
module ace_core::worker_config {
    use std::error;
    use std::option::{Self, Option};
    use std::signer::address_of;
    use std::string::{Self, String};

    /// The endpoint is empty or longer than `MAX_ENDPOINT_BYTES`.
    const E_BAD_ENDPOINT: u64 = 1;
    /// The worker registered no endpoint.
    const E_NO_ENDPOINT: u64 = 2;

    const MAX_ENDPOINT_BYTES: u64 = 256;

    struct Endpoint has key {
        endpoint: String,
    }

    /// Register the worker's endpoint, or replace the one it registered.
    public entry fun register_endpoint(worker: &signer, endpoint: String) {
        let len = string::length(&endpoint);
        assert!(len > 0 && len <= MAX_ENDPOINT_BYTES, error::invalid_argument(E_BAD_ENDPOINT));
        let addr = address_of(worker);
        if (exists<Endpoint>(addr)) {
            Endpoint[addr].endpoint = endpoint;
        } else {
            move_to(worker, Endpoint { endpoint });
        }
    }

    #[view]
    public fun has_endpoint(worker: address): bool {
        exists<Endpoint>(worker)
    }

    #[view]
    /// The worker's endpoint. Aborts if it registered none.
    public fun get_endpoint(worker: address): String {
        assert!(exists<Endpoint>(worker), error::not_found(E_NO_ENDPOINT));
        Endpoint[worker].endpoint
    }

    /// The worker's endpoint, `none` if it registered none.
    public fun endpoint_of(worker: address): Option<String> {
        if (exists<Endpoint>(worker)) option::some(Endpoint[worker].endpoint) else option::none()
    }
}
