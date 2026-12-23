// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Whether this version runs the network (docs/auditor/protocols.md §2.4): it is live iff
/// `ace_core::core::current() == @ace` and it has been activated (`ace::network::activate`,
/// which imports the core's handoff). Every entry function of a version calls `assert_live`, so
/// a version is read-only before its activation and after it handed over to a successor; its
/// views stay readable. Activation is the only state change a version accepts while the core
/// points at it and it is not yet active, so nothing can be registered before the handoff is
/// imported.
///
/// Functions that take the version's own signer as their authority (`assert_version_signer`)
/// also require the version to be live. The version account's key is zero once its last package
/// is published, and before that no core points at it (a successor is voted in only after its
/// key is checked to be zero), so only the version's own code can satisfy both.
module ace::live {
    use std::error;
    use std::signer::address_of;
    use ace_core::core;

    /// The core does not point at this version, or it is not activated yet.
    const E_NOT_LIVE: u64 = 1;
    /// The signer is not this version's own account.
    const E_NOT_VERSION_SIGNER: u64 = 2;
    /// `activate`: the core does not point at this version.
    const E_NOT_CURRENT: u64 = 3;
    /// `activate`: already activated.
    const E_ALREADY_ACTIVE: u64 = 4;

    /// Present at the version's address once it has been activated.
    struct Active has key {}

    /// True iff the core is initialized and points at this version.
    public fun is_current(): bool {
        core::initialized() && core::current() == @ace
    }

    /// True iff the version has been activated (it may have handed over since).
    public fun is_active(): bool {
        exists<Active>(@ace)
    }

    /// True iff the core points at this version and it has been activated.
    public fun is_live(): bool {
        is_current() && is_active()
    }

    public fun assert_live() {
        assert!(is_live(), error::invalid_state(E_NOT_LIVE));
    }

    /// `version` is this version's own signer and the version is live.
    public fun assert_version_signer(version: &signer) {
        assert!(address_of(version) == @ace, error::permission_denied(E_NOT_VERSION_SIGNER));
        assert_live();
    }

    /// The version's own signer, once: mark the version active. Requires the core to point at it.
    public fun activate(version: &signer) {
        assert!(address_of(version) == @ace, error::permission_denied(E_NOT_VERSION_SIGNER));
        assert!(is_current(), error::invalid_state(E_NOT_CURRENT));
        assert!(!is_active(), error::already_exists(E_ALREADY_ACTIVE));
        move_to(version, Active {});
    }

    #[test_only]
    /// Initialize the core (if not yet) with this version as `current`, for other packages' tests.
    public fun init_core_for_testing() {
        if (!core::initialized()) {
            let operator = aptos_framework::account::create_signer_for_test(@ace_core);
            core::initialize(&operator, @ace, vector[]);
        };
    }

    #[test_only]
    /// `init_core_for_testing`, then activate this version (if not yet), for other packages' tests.
    public fun init_for_testing() {
        init_core_for_testing();
        if (!is_active()) activate(&aptos_framework::account::create_signer_for_test(@ace));
    }

    #[test]
    fun test_live_follows_core_and_activation() {
        assert!(!is_live(), 0);
        init_core_for_testing();
        assert!(is_current() && !is_live(), 1);
        let me = aptos_framework::account::create_signer_for_test(@ace);
        activate(&me);
        assert!(is_live(), 2);
        assert_version_signer(&me);
        core::update(&me, @0xb, vector[]);
        assert!(!is_live() && is_active(), 3);
    }

    #[test]
    #[expected_failure(abort_code = 0x30001, location = Self)]
    fun test_not_live_before_initialize() {
        assert_live();
    }

    #[test]
    #[expected_failure(abort_code = 0x30001, location = Self)]
    fun test_not_live_before_activation() {
        init_core_for_testing();
        assert_live();
    }

    #[test]
    #[expected_failure(abort_code = 0x50002, location = Self)]
    fun test_other_signer_rejected() {
        init_for_testing();
        assert_version_signer(&aptos_framework::account::create_signer_for_test(@0x123));
    }

    #[test]
    #[expected_failure(abort_code = 0x80004, location = Self)]
    fun test_activate_once() {
        init_for_testing();
        activate(&aptos_framework::account::create_signer_for_test(@ace));
    }

    #[test]
    #[expected_failure(abort_code = 0x30003, location = Self)]
    /// A version the core does not point at cannot be activated.
    fun test_activate_requires_current() {
        let operator = aptos_framework::account::create_signer_for_test(@ace_core);
        core::initialize(&operator, @0xb, vector[]);
        activate(&aptos_framework::account::create_signer_for_test(@ace));
    }
}
