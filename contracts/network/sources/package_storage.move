// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Content-addressed staging for the packages authorized by an epoch proposal.
module ace::package_storage {
    use aptos_std::table::{Self, Table};
    use std::bcs;
    use std::hash;
    use std::signer;

    const E_MALFORMED_CHUNK: u64 = 1;
    const E_PACKAGE_SEALED: u64 = 2;
    const E_INCOMPLETE_PACKAGE: u64 = 3;
    const E_PACKAGE_HASH_MISMATCH: u64 = 4;
    const METADATA_INDEX: u64 = 0xffffffffffffffff;

    struct PackageRef has copy, drop, store {
        uploader: address,
        digest: vector<u8>,
    }

    /// The hash covers the BCS of these two fields in this order.
    struct PublishPayload has drop {
        metadata: vector<u8>,
        modules: vector<vector<u8>>,
    }

    struct StagedPackage has store {
        metadata: vector<u8>,
        modules: Table<u64, vector<u8>>,
        module_count: u64,
        sealed: bool,
    }

    struct Packages has key {
        entries: Table<vector<u8>, StagedPackage>,
    }

    /// METADATA_INDEX stages metadata. Other indices stage modules starting at zero.
    /// Offsets bind appends to the current length and reject already-committed chunks.
    entry fun stage_chunk(
        uploader: &signer,
        digest: vector<u8>,
        module_index: u64,
        offset: u64,
        chunk: vector<u8>,
    ) acquires Packages {
        assert!(digest.length() == 32 && !chunk.is_empty(), E_MALFORMED_CHUNK);
        let addr = signer::address_of(uploader);
        if (!exists<Packages>(addr)) move_to(uploader, Packages { entries: table::new() });
        let entries = &mut Packages[addr].entries;
        if (!entries.contains(digest)) {
            entries.add(digest, StagedPackage {
                metadata: vector[],
                modules: table::new(),
                module_count: 0,
                sealed: false,
            });
        };
        let pkg = entries.borrow_mut(digest);
        assert!(!pkg.sealed, E_PACKAGE_SEALED);
        if (module_index != METADATA_INDEX) {
            let index = module_index;
            assert!(index <= pkg.module_count, E_MALFORMED_CHUNK);
            if (index == pkg.module_count) {
                pkg.modules.add(index, vector[]);
                pkg.module_count += 1;
            };
            let bytes = pkg.modules.borrow_mut(index);
            assert!(bytes.length() == offset, E_MALFORMED_CHUNK);
            bytes.append(chunk);
        } else {
            assert!(pkg.metadata.length() == offset, E_MALFORMED_CHUNK);
            pkg.metadata.append(chunk);
        };
    }

    entry fun seal(uploader: &signer, digest: vector<u8>) acquires Packages {
        let pkg = Packages[signer::address_of(uploader)].entries.borrow_mut(digest);
        assert!(!pkg.sealed, E_PACKAGE_SEALED);
        let payload = assemble(pkg);
        assert!(hash::sha3_256(bcs::to_bytes(&payload)) == digest, E_PACKAGE_HASH_MISMATCH);
        pkg.sealed = true;
    }

    public(package) fun sealed_ref(uploader: address, digest: vector<u8>): PackageRef acquires Packages {
        assert!(exists<Packages>(uploader), E_INCOMPLETE_PACKAGE);
        let entries = &Packages[uploader].entries;
        assert!(entries.contains(digest) && entries.borrow(digest).sealed, E_INCOMPLETE_PACKAGE);
        PackageRef { uploader, digest }
    }

    public(package) fun payload(reference: &PackageRef): (vector<u8>, vector<vector<u8>>) acquires Packages {
        // Only seal() can set this flag and finalized bytes cannot be changed.
        let pkg = Packages[reference.uploader].entries.borrow(reference.digest);
        assert!(pkg.sealed, E_INCOMPLETE_PACKAGE);
        let PublishPayload { metadata, modules } = assemble(pkg);
        (metadata, modules)
    }

    fun assemble(pkg: &StagedPackage): PublishPayload {
        assert!(!pkg.metadata.is_empty() && pkg.module_count > 0, E_INCOMPLETE_PACKAGE);
        let modules = vector[];
        let i = 0;
        while (i < pkg.module_count) {
            modules.push_back(*pkg.modules.borrow(i));
            i += 1;
        };
        PublishPayload { metadata: pkg.metadata, modules }
    }
}
