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
        assert!(!worker_config::has_endpoint(@0xa1) && worker_config::endpoint_of(@0xa1).is_none(), 0);
        worker_config::register_endpoint(&w, utf8(b"http://a"));
        assert!(worker_config::has_endpoint(@0xa1) && worker_config::get_endpoint(@0xa1) == utf8(b"http://a"), 1);
        worker_config::register_endpoint(&w, utf8(b"http://b"));
        assert!(worker_config::endpoint_of(@0xa1) == option::some(utf8(b"http://b")), 2);
        assert!(worker_config::endpoint_of(@0xa2).is_none(), 3);
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace_core::worker_config)]
    fun test_empty_endpoint_rejected() {
        worker_config::register_endpoint(&create_signer_for_test(@0xa1), utf8(b""));
    }

    #[test]
    #[expected_failure(abort_code = 0x60002, location = ace_core::worker_config)]
    fun test_get_requires_registration() {
        worker_config::get_endpoint(@0xa1);
    }
}
