// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
/// `initialize` once by the operator; `update` only by the current version.
module ace_core::core_tests {
    use aptos_framework::account::create_signer_for_test;
    use ace_core::core;

    #[test(operator = @ace_core)]
    fun test_initialize_then_update_chain(operator: signer) {
        assert!(!core::initialized(), 0);
        core::initialize(&operator, @0xa, b"genesis");
        assert!(core::initialized() && core::current() == @0xa && core::handoff() == b"genesis", 1);
        core::update(&create_signer_for_test(@0xa), @0xb, b"a->b");
        assert!(core::current() == @0xb && core::handoff() == b"a->b", 2);
        core::update(&create_signer_for_test(@0xb), @0xc, b"b->c");
        assert!(core::current() == @0xc && core::handoff() == b"b->c", 3);
    }

    #[test(other = @0x123)]
    #[expected_failure(abort_code = 0x50001, location = ace_core::core)]
    fun test_initialize_only_by_operator(other: signer) {
        core::initialize(&other, @0xa, vector[]);
    }

    #[test(operator = @ace_core)]
    #[expected_failure(abort_code = 0x80002, location = ace_core::core)]
    fun test_initialize_once(operator: signer) {
        core::initialize(&operator, @0xa, vector[]);
        core::initialize(&operator, @0xb, vector[]);
    }

    #[test(operator = @ace_core)]
    #[expected_failure(abort_code = 0x50003, location = ace_core::core)]
    /// The operator has no say after `initialize`.
    fun test_update_not_by_operator(operator: signer) {
        core::initialize(&operator, @0xa, vector[]);
        core::update(&operator, @0xb, vector[]);
    }

    #[test(operator = @ace_core)]
    #[expected_failure(abort_code = 0x50003, location = ace_core::core)]
    /// A version that handed over cannot update again.
    fun test_update_not_by_previous_version(operator: signer) {
        core::initialize(&operator, @0xa, vector[]);
        core::update(&create_signer_for_test(@0xa), @0xb, vector[]);
        core::update(&create_signer_for_test(@0xa), @0xc, vector[]);
    }

    #[test]
    #[expected_failure(abort_code = 0x30004, location = ace_core::core)]
    fun test_current_before_initialize_aborts() {
        core::current();
    }

    #[test]
    #[expected_failure(abort_code = 0x30004, location = ace_core::core)]
    fun test_update_before_initialize_aborts() {
        core::update(&create_signer_for_test(@0xa), @0xb, vector[]);
    }
}
