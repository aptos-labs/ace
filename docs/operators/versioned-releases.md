# Committee-governed code releases

Core is a standalone immutable Move package. Its only dependency is the Aptos
Framework. Core stores its own governance committee and the active release
address. ACE and its client view have their own deployments and can be
published before or after Core. The SDK connects the two with separate views.

## Bootstrap

1. Publish ACE's packages at the network state address in the order in
   [the deployment helper](../../cli/src/deploy-contracts.ts). For this release
   profile, set `upgrade_policy = "immutable"` on the ACE packages in the
   dependency tree of the client view. Register workers and initialize that
   network using the existing ACE entry functions.
2. Publish [ClientView](../../contracts/client-view/Move.toml) at a release
   address with its immutable package policy. Bind `ace_version` to the
   release address and `ace` to the ACE network state address. Record a
   32-byte digest of the manifest describing the deployed code and
   dependencies. Committee members verify the published code before voting.
3. Publish [Core](../../contracts/core/Move.toml) at a separate fixed address,
   binding `ace_core` to that address. Call
   `core::initialize(members, version_addr, manifest_digest)` once with the
   Core publisher signer. Core records its initial committee without
   reading ACE.
4. Configure the TypeScript SDK with
   `new AceDeployment({ apiEndpoint, contractAddr: aceAddress, coreAddr })`.
   Continue configuring the workers with the ACE network address.

## Activate a release

A Core committee member publishes a proposal with
`core::propose_release(version_addr, manifest_digest, expires_at_micros)`.
The expiration is an absolute Aptos ledger timestamp in microseconds.
The proposer casts the first vote. Other Core committee members call
`core::approve_proposal(proposer, proposal_id)`. Find the proposal ID through
`core::proposal_id(proposer)` or the `ProposalCreated` event.

After `n − f` approvals, anyone can call
`core::execute_proposal(proposer, proposal_id)`. Activation changes Core's
release generation. The same flow can restore a known-good release if the
current one fails. Core checks every proposal against its committee epoch
and release generation. Use `core::clear_stale_proposal` to drop an expired
or superseded proposal.

## Rotate the Core committee

A Core committee member calls `core::propose_committee(members, expires_at_micros)`.
The current Core committee approves through the same `n − f` workflow. Execution
advances Core's committee epoch and invalidates prior votes. If Core membership
should track the ACE service committee, operators coordinate this proposal with
the ACE handoff. ACE resharing and its service epoch do not update Core state.

## SDK reads

The SDK calls `core::active_version()` at the fixed Core address, then
`client_view::snapshot_v1()` at the returned release address. Both views use the
same ledger version. Browser clients obtain the ledger version first when
response headers may be hidden by CORS. The second view returns the ACE
discovery snapshot, PQ labels, and current PQ keys in committee order. An empty
byte vector preserves the slot of a worker without a PQ key. Keep this view's ABI
compatible for existing client SDKs.
