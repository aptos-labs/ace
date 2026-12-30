// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// The two endpoints a worker serves at: a long-term resource under the worker's account, kept in
/// the core so that it does not depend on which version of the packages runs the network. Nodes,
/// clients and the versions read it; only the worker writes it, and may change it at any time
/// (docs/auditor/protocols.md §6.5).
///
/// - the **user endpoint** is where clients send their requests; the versions copy it into the
///   epoch's state (`network_view`), so clients read it from there;
/// - the **peer endpoint** is where the other nodes pull what the protocols serve them (dealings,
///   reconstructions). Only nodes read it, directly from here.
module ace_core::worker_config {
    use std::error;
    use std::option::{Self, Option};
    use std::signer::address_of;
    use std::string::{Self, String};

    /// An endpoint is empty or longer than `MAX_ENDPOINT_BYTES`.
    const E_BAD_ENDPOINT: u64 = 1;
    /// The worker registered no endpoints.
    const E_NO_ENDPOINTS: u64 = 2;

    const MAX_ENDPOINT_BYTES: u64 = 256;

    struct Endpoints has key {
        user: String,
        peer: String,
    }

    /// Register the worker's endpoints, or replace the ones it registered.
    public entry fun register_endpoints(worker: &signer, user_endpoint: String, peer_endpoint: String) {
        assert_valid(&user_endpoint);
        assert_valid(&peer_endpoint);
        let addr = address_of(worker);
        if (exists<Endpoints>(addr)) {
            let e = &mut Endpoints[addr];
            e.user = user_endpoint;
            e.peer = peer_endpoint;
        } else {
            move_to(worker, Endpoints { user: user_endpoint, peer: peer_endpoint });
        }
    }

    fun assert_valid(endpoint: &String) {
        let len = string::length(endpoint);
        assert!(len > 0 && len <= MAX_ENDPOINT_BYTES, error::invalid_argument(E_BAD_ENDPOINT));
    }

    #[view]
    public fun has_endpoints(worker: address): bool {
        exists<Endpoints>(worker)
    }

    #[view]
    /// The worker's user endpoint. Aborts if it registered none.
    public fun get_user_endpoint(worker: address): String {
        assert!(exists<Endpoints>(worker), error::not_found(E_NO_ENDPOINTS));
        Endpoints[worker].user
    }

    #[view]
    /// The worker's peer endpoint. Aborts if it registered none.
    public fun get_peer_endpoint(worker: address): String {
        assert!(exists<Endpoints>(worker), error::not_found(E_NO_ENDPOINTS));
        Endpoints[worker].peer
    }

    /// The worker's user endpoint, `none` if it registered none.
    public fun user_endpoint_of(worker: address): Option<String> {
        if (exists<Endpoints>(worker)) option::some(Endpoints[worker].user) else option::none()
    }

    /// The worker's peer endpoint, `none` if it registered none.
    public fun peer_endpoint_of(worker: address): Option<String> {
        if (exists<Endpoints>(worker)) option::some(Endpoints[worker].peer) else option::none()
    }
}
