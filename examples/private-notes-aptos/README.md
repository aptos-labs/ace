# Private notes (Aptos, post-quantum PRF)

Every Aptos account gets its own notes key from the ACE network, and only that account can get it. A user can encrypt notes in one place and read them anywhere else: the key is never stored, the user asks the network for it again. The guide behind it: [`docs/developers/app-developer-guide/pq-prf-aptos.md`](../../docs/developers/app-developer-guide/pq-prf-aptos.md).

## How it works

- **Label.** A user's label is `"private-notes/v1/" ‖ the user's address` (49 bytes), so every user has their own value.
- **Proof.** The user's Ed25519 public key followed by their signature over

  ```
  BCS("ACE-EXAMPLE-PRIVATE-NOTES-v1") ‖ app address ‖ BCS(label) ‖ response_enc_key
  ```

  The signature covers the session's response key, so a node that sees the proof cannot reuse it with a key of its own. The tag and the app's address make it useless for anything else.
- **The view** in the app contract ([`contract/sources/private_notes.move`](./contract/sources/private_notes.move)) says yes only if the label is well formed, the public key is the current key of the account in the label (its authentication key is `SHA3-256(public key ‖ 0x00)`), and the signature checks. It keeps no state and never aborts.
- **The client** ([`src/notes.ts`](./src/notes.ts)) builds the label and the proof and derives the 32-byte secret with `ACE.PQPRF_Aptos.DerivationSession`. [`src/encryption.ts`](./src/encryption.ts) seals notes with AES-256-GCM under a key derived from it.

Because the value depends on the address and not on the key, a user who rotates their account key keeps the same notes key. The view accepts single-signer Ed25519 accounts (what `Account.generate()` creates); other account types, and wallets that wrap what they sign in their own message format, need a view that checks their format.

## Layout

| Path | What |
|---|---|
| `contract/` | The app contract: the Move package (`app::private_notes`) and its unit tests |
| `src/` | The client: label, proof, derivation, note encryption |
| `scripts/run-localnet.ts` | End to end on a local ACE network |
| `scripts/demo.ts` | The client against a running ACE network |

## Run it

From the repository root, once: `pnpm install`.

**Move unit tests** (the aptos CLI on `PATH`):

```sh
cd examples/private-notes-aptos
pnpm test:move
```

**End to end on a local network.** Needs the aptos CLI and the node binary (`cargo build` at the repository root; the script runs it unless `ACE_SKIP_CARGO_BUILD` is set). The script starts a localnet, publishes the ACE core and one ACE contract, starts 4 nodes, has the committee create a post-quantum PRF secret, publishes this app contract, and then:

1. Alice derives her secret and seals a note; in a new session she derives it again and opens the note.
2. Bob asks for Alice's secret with his own signature: every node refuses (HTTP 403).
3. A proof Alice made is sent again with another response key: every node refuses.
4. Bob derives his own secret: it differs from Alice's and does not open her note.

```sh
pnpm e2e:localnet
```

It takes a few minutes and stops the localnet and the nodes when it ends. If a localnet already runs on port 8080, it asks whether to stop it (in a terminal) or exits with an error.

**Against a running network** (for example one you set up with the `ace` CLI): publish the app contract, then run the demo with a funded test account.

```sh
aptos move publish --package-dir contract --named-addresses app=<your account> --private-key <key> --url <fullnode>
ACE_API=<fullnode> ACE_CORE=<core address> ACE_KEYPAIR_ID=<PQ PRF secret> \
APP_ADDRESS=<your account> APP_CHAIN_ID=<chain id> USER_PRIVATE_KEY=<test account key> \
pnpm demo
```

`ace network-status` shows the core address and the network's secrets. The nodes call the view on the app's chain, so it must be one they have a fullnode for: mainnet (1), testnet (2), localnet (4), shelbynet (119) or shelby-private-beta (125), set with `--aptos-<chain>-api`.
