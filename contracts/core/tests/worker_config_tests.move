// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace_core::worker_config_tests {
    use std::option;
    use std::string::utf8;
    use aptos_framework::account::create_signer_for_test;
    use ace_core::worker_config;

    #[test]
    fun test_register_read_and_replace() {
        let w = create_signer_for_test(@0xa1);
        assert!(!worker_config::has_endpoints(@0xa1) && worker_config::user_endpoint_of(@0xa1).is_none(), 0);
        worker_config::register_endpoints(&w, utf8(b"http://a-user"), utf8(b"http://a-peer"));
        assert!(worker_config::has_endpoints(@0xa1), 1);
        assert!(worker_config::get_user_endpoint(@0xa1) == utf8(b"http://a-user"), 2);
        assert!(worker_config::get_peer_endpoint(@0xa1) == utf8(b"http://a-peer"), 3);
        worker_config::register_endpoints(&w, utf8(b"http://b-user"), utf8(b"http://b-peer"));
        assert!(worker_config::user_endpoint_of(@0xa1) == option::some(utf8(b"http://b-user")), 4);
        assert!(worker_config::peer_endpoint_of(@0xa1) == option::some(utf8(b"http://b-peer")), 5);
        assert!(worker_config::user_endpoint_of(@0xa2).is_none() && worker_config::peer_endpoint_of(@0xa2).is_none(), 6);
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace_core::worker_config)]
    fun test_empty_user_endpoint_rejected() {
        worker_config::register_endpoints(&create_signer_for_test(@0xa1), utf8(b""), utf8(b"http://p"));
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace_core::worker_config)]
    fun test_empty_peer_endpoint_rejected() {
        worker_config::register_endpoints(&create_signer_for_test(@0xa1), utf8(b"http://u"), utf8(b""));
    }

    #[test]
    #[expected_failure(abort_code = 0x60002, location = ace_core::worker_config)]
    fun test_get_requires_registration() {
        worker_config::get_peer_endpoint(@0xa1);
    }
}
