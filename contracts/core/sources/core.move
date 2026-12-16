// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// The fixed entry point of an ACE deployment (docs/auditor/protocols.md §10.1). Published once,
/// immutable, at the operator's account. It records which version runs the network (`current`,
/// the address of a version's packages) and the handoff that version left for its successor
/// (`handoff`, opaque bytes: only versions parse them).
///
/// - `initialize` (the operator, once) names the first version and its genesis handoff.
/// - `update` (only the current version, with its own signer) names the next version and the
///   handoff for it.
///
/// Readers (nodes, SDKs, the CLI) hold only this address: they read `current()` and then that
/// version's state. A version whose address is no longer `current()` is read-only.
module ace_core::core {
    use std::error;
    use std::signer::address_of;
    use aptos_framework::event;

    /// `initialize` was not signed by the account this package is published at.
    const E_NOT_OPERATOR: u64 = 1;
    /// `initialize` ran before.
    const E_ALREADY_INITIALIZED: u64 = 2;
    /// `update` was not signed by the current version.
    const E_NOT_CURRENT_VERSION: u64 = 3;
    /// `initialize` has not run yet.
    const E_NOT_INITIALIZED: u64 = 4;

    struct Core has key {
        /// Address of the version that runs the network.
        current: address,
        /// What `current` was handed when it took over (genesis: from `initialize`).
        handoff: vector<u8>,
    }

    #[event]
    /// `current` changed from `previous` (`@0x0` at `initialize`) to `current`.
    struct VersionChanged has drop, store {
        previous: address,
        current: address,
    }

    /// Once, by the operator: `first_version` runs the network from now on and reads
    /// `initial_handoff` (the genesis handoff) when it activates.
    public entry fun initialize(operator: &signer, first_version: address, initial_handoff: vector<u8>) {
        assert!(address_of(operator) == @ace_core, error::permission_denied(E_NOT_OPERATOR));
        assert!(!exists<Core>(@ace_core), error::already_exists(E_ALREADY_INITIALIZED));
        move_to(operator, Core { current: first_version, handoff: initial_handoff });
        event::emit(VersionChanged { previous: @0x0, current: first_version });
    }

    /// By the current version only (`version` is its own signer): `next` runs the network from now
    /// on and reads `handoff` when it activates.
    public fun update(version: &signer, next: address, handoff: vector<u8>) acquires Core {
        assert!(exists<Core>(@ace_core), error::invalid_state(E_NOT_INITIALIZED));
        let core = &mut Core[@ace_core];
        let previous = core.current;
        assert!(address_of(version) == previous, error::permission_denied(E_NOT_CURRENT_VERSION));
        core.current = next;
        core.handoff = handoff;
        event::emit(VersionChanged { previous, current: next });
    }

    #[view]
    /// The version that runs the network. Aborts before `initialize`.
    public fun current(): address acquires Core {
        assert!(exists<Core>(@ace_core), error::invalid_state(E_NOT_INITIALIZED));
        Core[@ace_core].current
    }

    #[view]
    /// The handoff `current()` was given. Aborts before `initialize`.
    public fun handoff(): vector<u8> acquires Core {
        assert!(exists<Core>(@ace_core), error::invalid_state(E_NOT_INITIALIZED));
        Core[@ace_core].handoff
    }

    #[view]
    /// Whether `initialize` has run.
    public fun initialized(): bool {
        exists<Core>(@ace_core)
    }
}
