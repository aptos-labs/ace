// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Per-attempt worker X-Wing keys for post-quantum (PQ) secrets.
/// See docs/auditor/protocols.md §9.5 and docs/auditor/wire-formats.md §11.7.
///
/// Each key is registered for one epoch-change attempt, named by its epoch-change id: the address
/// of the attempt's `ace::epoch_change` session object. When an attempt that involves a secret
/// starts (`ace::epoch_change` state AWAIT_KEYS), every node that must take part (the new
/// committee, plus the old committee if a secret is reshared) samples a fresh `epoch_seed`,
/// derives an X-Wing key pair from it, and registers the public key here under the attempt's
/// epoch-change id. When AWAIT_KEYS ends, `ace::epoch_change` records the attempt's key set: the
/// nodes that hold a key for exactly that epoch change. Every PQ VSS session of the attempt pins
/// exactly those keys (`(worker, epoch_change)` names one key), so a later registration changes
/// nothing. That one key receives every share dealt in the transition and the DKR masked
/// openings; if the attempt reaches DONE it is also the worker's request-envelope key for the
/// whole epoch (`ace::network`'s state view lists it per node). Because the decryption key is
/// erased one buffer window after the epoch ends (or once the attempt FAILED), recorded
/// ciphertexts stop being decryptable even if the account key later leaks (forward security).
///
/// Authentication: registration is a transaction signed by the worker's account, so the key is
/// bound to the account by the transaction signature; no separate signature field is stored. When
/// a version takes over, the keys of the epoch change that set up the current epoch are seeded
/// here by the version itself (`seed`), from the handoff.
///
/// A `(worker, epoch_change)` pair is registered once, so it always names one key.
///
/// Retention: at most `MAX_RETAINED_KEYS` keys are kept per worker, but `register` never prunes a
/// key whose epoch change is protected. `ace::network` protects the current epoch change (the
/// active request-envelope key), the previous one (buffer window) and the running attempt
/// (`set_protected_epoch_changes`, with the version's own signer). Other keys are pruned oldest
/// first, in registration order. All of it is stored in one resource at the version's address.
module ace::pq_share_key {
    use std::bcs;
    use std::error;
    use std::option::{Self, Option};
    use std::signer::address_of;
    use aptos_std::table::{Self, Table};
    use ace::live;
    use ace::pke;

    /// The key is not an X-Wing (PKE scheme 2) key.
    const E_REQUIRES_XWING: u64 = 1;
    /// The worker already registered a key for this epoch change.
    const E_ALREADY_REGISTERED: u64 = 2;
    /// The worker has no registered key for the requested epoch change.
    const E_KEY_NOT_FOUND: u64 = 3;
    /// `@0x0` names no epoch change.
    const E_NO_EPOCH_CHANGE: u64 = 4;

    /// Keys retained per worker: the current epoch's (request-envelope key), the previous
    /// epoch's (buffer window), the running attempt's, plus one spare. Protected epoch changes
    /// (see module docs) are never pruned, so failed attempts cannot push the active key out.
    const MAX_RETAINED_KEYS: u64 = 4;

    struct ShareKey has copy, drop, store {
        epoch_change: address,
        ek: pke::EncryptionKey,
    }

    struct Registry has key {
        /// Per worker, in registration order; the last entry is the latest.
        keys: Table<address, vector<ShareKey>>,
        /// Epoch changes whose keys `register` never prunes: the current and previous epoch
        /// changes and the running attempt.
        protected: vector<address>,
    }

    fun init_module(version: &signer) {
        move_to(version, Registry { keys: table::new(), protected: vector[] });
    }

    /// Register the caller's key for `epoch_change`.
    /// `ek_bytes` = BCS `pke::EncryptionKey` = [0x02][ULEB128(1216)][1216B X-Wing pk] (1219 bytes).
    public entry fun register(worker: &signer, epoch_change: address, ek_bytes: vector<u8>) acquires Registry {
        live::assert_live();
        insert(address_of(worker), epoch_change, pke::enc_key_from_bytes(ek_bytes));
    }

    /// The version's own signer: record `worker`'s key for `epoch_change` as handed over by the
    /// predecessor.
    public fun seed(version: &signer, worker: address, epoch_change: address, ek: pke::EncryptionKey) acquires Registry {
        live::assert_version_signer(version);
        insert(worker, epoch_change, ek);
    }

    fun insert(worker: address, epoch_change: address, ek: pke::EncryptionKey) acquires Registry {
        assert!(epoch_change != @0x0, error::invalid_argument(E_NO_EPOCH_CHANGE));
        assert!(pke::get_enc_key_scheme(&ek) == pke::scheme_xwing(), error::invalid_argument(E_REQUIRES_XWING));
        let registry = &mut Registry[@ace];
        let protected = registry.protected;
        if (!registry.keys.contains(worker)) registry.keys.add(worker, vector[]);
        let keys = registry.keys.borrow_mut(worker);
        assert!(!keys.any(|k| k.epoch_change == epoch_change), error::invalid_argument(E_ALREADY_REGISTERED));
        keys.push_back(ShareKey { epoch_change, ek });
        // Prune oldest first, skipping protected epoch changes and the key just registered.
        while (keys.length() > MAX_RETAINED_KEYS) {
            let last = keys.length() - 1;
            let (found, idx) = keys.find(|k| !protected.contains(&k.epoch_change));
            if (!found || idx == last) break;
            keys.remove(idx);
        };
    }

    /// The version's own signer: replace the protected epoch changes (`@0x0` entries are
    /// dropped).
    public fun set_protected_epoch_changes(version: &signer, epoch_changes: vector<address>) acquires Registry {
        live::assert_version_signer(version);
        Registry[@ace].protected = epoch_changes.filter(|ec| *ec != @0x0);
    }

    #[view]
    /// The epoch changes whose keys `register` never prunes.
    public fun protected_epoch_changes(): vector<address> acquires Registry {
        Registry[@ace].protected
    }

    fun keys_of(worker: address): vector<ShareKey> acquires Registry {
        let registry = &Registry[@ace];
        if (registry.keys.contains(worker)) *registry.keys.borrow(worker) else vector[]
    }

    #[view]
    public fun has_key(worker: address): bool acquires Registry {
        keys_of(worker).length() > 0
    }

    #[view]
    /// Whether the worker has a key registered for exactly `epoch_change`.
    public fun has_key_for(worker: address, epoch_change: address): bool acquires Registry {
        keys_of(worker).any(|k| k.epoch_change == epoch_change)
    }

    #[view]
    /// Epoch change of the latest registered key. Aborts if the worker has none.
    public fun latest_epoch_change(worker: address): address acquires Registry {
        let keys = keys_of(worker);
        assert!(keys.length() > 0, error::not_found(E_KEY_NOT_FOUND));
        keys[keys.length() - 1].epoch_change
    }

    /// The key registered for `epoch_change`, if any (never registered, or pruned: none).
    public fun find_key(worker: address, epoch_change: address): Option<pke::EncryptionKey> acquires Registry {
        let keys = keys_of(worker);
        let (found, idx) = keys.find(|k| k.epoch_change == epoch_change);
        if (found) option::some(keys[idx].ek) else option::none()
    }

    /// The key registered for `epoch_change`. Aborts if absent.
    public fun get_key(worker: address, epoch_change: address): pke::EncryptionKey acquires Registry {
        let key = find_key(worker, epoch_change);
        assert!(key.is_some(), error::not_found(E_KEY_NOT_FOUND));
        key.destroy_some()
    }

    #[view]
    /// BCS of the key registered for `epoch_change` (1219 bytes). Aborts if absent.
    public fun get_key_bcs(worker: address, epoch_change: address): vector<u8> acquires Registry {
        bcs::to_bytes(&get_key(worker, epoch_change))
    }

    #[view]
    /// BCS of all retained keys as `vector<(address epoch_change, pke::EncryptionKey)>`, in
    /// registration order.
    public fun get_all_keys_bcs(worker: address): vector<u8> acquires Registry {
        bcs::to_bytes(&keys_of(worker))
    }

    #[test_only]
    use ace::pke_xwing;

    #[test_only]
    /// Core, endpoints and key registry of a live version, for other packages' tests.
    public fun setup_for_testing() {
        live::init_for_testing();
        init_tables_for_testing();
    }

    #[test_only]
    /// The endpoint and key tables (what publishing creates), for other packages' tests.
    public fun init_tables_for_testing() {
        ace::worker_config::init_for_testing();
        let version = aptos_framework::account::create_signer_for_test(@ace);
        if (!exists<Registry>(@ace)) init_module(&version);
    }

    #[test_only]
    /// A valid X-Wing `pke::EncryptionKey` encoding; `tweak` alters the last byte.
    public fun test_xwing_ek_bytes(tweak: u8): vector<u8> {
        let out = vector[2u8];
        out.append(pke_xwing::golden_enc_key_inner());
        let last = out.length() - 1;
        out[last] = out[last] ^ tweak;
        out
    }

    #[test_only]
    /// The version's own signer, to set protected epoch changes in tests.
    public fun set_protected_for_testing(epoch_changes: vector<address>) acquires Registry {
        set_protected_epoch_changes(&aptos_framework::account::create_signer_for_test(@ace), epoch_changes);
    }
}
