# Committee-governed code releases

Use a fresh fixed address for Core and the shared network state. The first release
profile switches the client-facing contract code independently of epoch changes
and keeps the existing DKG, DKR, worker endpoints, and share stores at the fixed
address. ACE's normal deployment flow continues to use the legacy profile.

## Bootstrap

1. In a working copy of the Move manifests, replace the ACE address placeholder
   with the fixed Core address. Set `upgrade_policy = "immutable"` on all 16
   fixed packages and publish them in the order in
   [the deployment helper](../../cli/src/deploy-contracts.ts). The immutable
   client view depends on these immutable packages.
2. Publish [ClientView](../../contracts/client-view/Move.toml) at a separate
   address, binding its `ace_version` named address to the publisher. Keep the
   package policy immutable. Record the address and the 32-byte digest of a
   manifest identifying the deployed modules and their bytecode. Verify the
   actual published packages, including their dependencies.
3. Register the workers' endpoints and keys at the fixed Core address using
   the normal worker configuration entry functions. At that same address
   call `core::start_initial_epoch(nodes, threshold, resharing_interval_secs,
   version_addr, manifest_digest)` from the bootstrap signer.
4. Configure workers with the fixed network address. Configure the TypeScript
   SDK with `new AceDeployment({ apiEndpoint, contractAddr: coreAddress,
   versioned: true })`.

## Activate a release

Publish and independently verify the candidate at a new immutable address.
A current committee member calls `core::propose_release` with the address,
manifest digest, and expiration as an absolute Aptos ledger timestamp in
microseconds. The proposer casts the first vote. Other members call
`core::approve_release(proposer, proposal_id)`. The proposal ID is available
via `core::proposal_id(proposer)` and the `ReleaseProposed` event.

After `n − f` approvals, anyone can call
`core::activate_release(proposer, proposal_id)` while no epoch transition is
in progress. Votes are scoped to the exact proposal, epoch, and active
release generation. A new activation or epoch invalidates old votes.
`core::clear_stale_release` discards stale proposals without consulting the
candidate. To recover from a broken release, propose a known-good immutable
address and follow the same approval process.

Core's fixed address serves `core::active_version()`. The SDK reads
`client_view::snapshot_v1()` at the returned address using the same ledger
version. Keep that view compatible with existing SDKs. Its payload includes
the normal discovery snapshot, the PQ labels, and the current PQ keys in
committee order. A missing PQ key is represented by an empty byte vector
in the original worker slot.
