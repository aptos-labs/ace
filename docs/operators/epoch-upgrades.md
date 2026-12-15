# Epoch proposals and package upgrades

An epoch proposal specifies the next committee, BLS threshold, epoch duration,
retained keypair IDs, and any new secret requests. Its voting session remains
valid across automatic resharing. Each manual proposal records the current
accepted count at submission. Governance quorum is `n - floor((n - 1) / 3)`.
Use `voting::vote` to approve a specific session. When `network::touch` first
executes a quorum-approved manual proposal with a matching count, it accepts
that proposal, increments the count, and cancels every competing proposal.
This happens in the same transaction that publishes the first package or
starts the epoch change. Later touches for the same proposal leave the count
as is. An accepted proposal consumes its count even if the handoff later
fails. Submit the next proposal once the ongoing manual execution has ended.
Inspect the current count and a proposal's base count with
`network::manual_proposal_sequence(voting_session)`.

## Set up package publishing

Publish ACE at an Aptos resource account. During bootstrap the temporary
resource-account signer can publish the initial compatible packages and
initialize the network. Then call
`network::seal_upgrade_authority(resource_account_origin)` with that signer.
Aptos transfers the signer capability to ACE and zeros the account's
authentication key. Subsequent publishes are authorized through the
committee. A regular account does not have the resource-account capability
needed for this handoff.

## Stage and propose an upgrade

1. Build a publish payload for each package with
   `aptos move build-publish-payload --json-output-file <file>` using the
   deployed ACE address. Extract the metadata bytes and the ordered array
   of module bytes.
2. Compute the SHA3-256 digest of the BCS serialization of the metadata
   byte vector followed by the vector of module byte vectors. The same
   uploader calls `package_storage::stage_chunk(digest, module_index,
   offset, chunk)` for every chunk. Use `18446744073709551615` for metadata
   and zero-based indices for modules. The offset is the current byte
   length of that metadata or module stream.
3. The uploader calls `package_storage::seal(digest)` to check the digest
   and freeze the staged bytes. Committee members review the payloads and
   their order. Each prefix of the release must serve the old epoch
   until the new behavior is enabled.
4. In `ace proposal new`'s TOML, list
   `packages_to_publish = [{ uploader = "0x…", digest = "0x…" }]` in publish
   order. Set `publish_before_micros` to an absolute ledger timestamp and
   optionally include `features_to_activate`. The CLI submits
   `network::new_upgrade_proposal`. The upgrade plan is readable with
   `network::proposal_upgrade(voting_session)`.

After quorum, each call to `network::touch()` publishes one sealed package to
the same ACE address. The cursor advances only on a committed publication.
`publication_progress` reports the current proposal and cursor. The next
touch after the last publication starts DKG/DKR. Completing the handoff
activates the specified feature IDs, readable via `network::feature_enabled`.

An expired publication is cleared by `touch()`. Packages published by
earlier transactions remain on chain. The current epoch can keep serving
while the committee prepares a fresh compatible proposal.
