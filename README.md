# ACE

ACE is a protocol for access-controlling encrypted data with smart contracts.

> ⚠️ **Prototype**: ACE is currently a prototype and not yet ready for production use.

With ACE, dApps can support privacy scenarios like these — without any single party holding a decryption key:
- **Pay-to-decrypt**: Alice sells her album as encrypted files; Bob can only decrypt after paying.
- **Time-locked release**: A journalist encrypts a story that auto-releases on January 1, 2027. Until then, no one can decrypt it.
- **ZK-gated access**: A DeFi protocol gates content to users who can prove age ≥ 18 via a zero-knowledge proof, without revealing the actual age.
- **The general pattern**: Encrypt now; let a contract decide who can decrypt later.

This monorepo provides the contracts, the node binary (`network-node`), the operator CLI, SDKs and examples.

**What a network deployed from this repository serves:** a post-quantum threshold PRF for Aptos apps. A client asks the network for a value derived from `(secret, contract, label)` and attaches a proof; the nodes release their partials only if the app's Aptos module accepts the proof, and the client combines them. The network does not authenticate users: the app decides. The SDK also contains threshold-IBE encryption and threshold-VRF flows (Aptos and Solana); release-v5 ACE networks serve those.

## Design Overview

### Roles

| Role | Responsibility |
|------|---------------|
| **App developer** | Deploys an Aptos module whose view `on_ace_prf_request(label, response_enc_key, proof)` decides which requests are served; integrates the SDK |
| **End user** | Gets a proof the app accepts, over the request's response key |
| **Node operator** | Runs a node for a committee member: holds a share of every secret and answers permitted requests |
| **Committee** | The current nodes. Admits and removes nodes, creates and drops secrets, and switches the network to a new version, by proposals that need `n − f` votes |
| **Deployment operator** | Publishes the core contract and runs genesis once. Holds no power afterwards |

### Trust Assumptions

- **Threshold:** a committee of `n` (4 to 20) tolerates `f = ⌊(n−1)/3⌋` faulty nodes. A secret's threshold is `t = f + 1`: no `f` nodes learn it or can answer a request on their own, and a client accepts a value only if `t + f` responses agree on it.
- **The app module is truth:** nodes trust the app's view result. The security of an app reduces to the correctness of its module and the integrity of the chain. The module must bind the request's response key in its proof check; otherwise a node that served a request can replay the proof to the others with its own key and learn the output.
- **Nodes run their own fullnodes** (in production): a node that relies on a shared RPC endpoint inherits the trust assumptions of that provider.
- **Nobody else controls the contracts:** the core and every version are immutable; switching versions is a committee vote ([`docs/operators/deployment.md`](./docs/operators/deployment.md)).

Details: [`docs/auditor/trust-model.md`](./docs/auditor/trust-model.md).

### Interaction Flow

```
App developer                 End user                      Nodes (committee of n)
─────────────────────         ─────────────────────         ─────────────────────
(1) Deploy the app module
    with on_ace_prf_request
                              (2) Get a proof the app
                                  accepts, over the SDK
                                  session's response key

                              (3) The SDK encrypts the
                                  request (label, response
                                  key, proof) to each node's
                                  epoch key
                                                            (4) Each node calls the
                                                                app's view; if true,
                                                                returns a partial
                                                                encrypted to the
                                                                response key

                              (5) SDK collects partials,
                                  robust-decodes the value
```

### Deployment Model

A deployment is one **core** (at the deployment operator's account) and a chain of **versions**. The core records which version runs the network; nodes and clients hold only the core address and read the running version through it. A new version is deployed by anyone, vetted by each committee member against the source at its release tag, and takes over when a proposal naming it completes its epoch change. See [`docs/operators/deployment.md`](./docs/operators/deployment.md) and [`docs/auditor/protocols.md`](./docs/auditor/protocols.md) §2.

---

## Project Structure

| Package | Description |
|---------|-------------|
| [`contracts`](./contracts) | Move packages: `core`, and the version packages (`network`, `voting`, `pq-vss`, `pq-recon`, `pq-dkg`, `pq-dkr`, `secret-usage`, `pke`) |
| [`worker-components`](./worker-components) | Rust: `network-node` (the node), `pilvi` (post-quantum VSS and PRF), `vss-common`, `state-store` |
| [`cli`](./cli) | Operator CLI (`ace`): deployments, versions, nodes, proposals |
| [`ts-sdk`](./ts-sdk) | TypeScript SDK (`@aptos-labs/ace-sdk`) |
| [`rust-sdk`](./rust-sdk), [`python-sdk`](./python-sdk) | Rust and Python SDKs (threshold-IBE and threshold-VRF flows, served by release-v5 networks) |
| [`scenarios`](./scenarios) | Localnet end-to-end tests: each PQ protocol on its own (VSS, dual VSS, DKG, DKR, reconstruction, epoch change), derivation after DKG and DKR, fault tolerance, version switch, full lifecycle |
| [`test-fixtures`](./test-fixtures) | Cross-implementation test vectors |
| [`docs/auditor`](./docs/auditor) | Protocol specifications (cryptography, trust model, protocols, wire formats) — start here for audit |
| [`docs/operators`](./docs/operators) | Deployment, versions and the node's state store |
| [`docs/developers/app-developer-guide`](./docs/developers/app-developer-guide) | App developer how-tos (flows served by release-v5 networks) |
| [`examples`](./examples) | Example apps (see [Examples](#examples)) |

---

## App Developer Guide

App developers write the on-chain policy that ACE checks, then use the TypeScript SDK from the client.

### Post-quantum PRF

An app gates the PQ PRF with one Aptos view:

```move
#[view]
public fun on_ace_prf_request(label: vector<u8>, response_enc_key: vector<u8>, proof: vector<u8>): bool
```

Every node calls it for every request and serves only on `true`. `proof` is whatever the app defines. **The proof must bind `response_enc_key`**: a node sees every request it serves, so if the view accepted the proof with any response key, a node could replay it to the other nodes with its own key and learn the output. The SDK hands the app the response key to sign over:

```typescript
const session = await ACE.PQPRF_Aptos.DerivationSession.create({ aceDeployment, keypairId, contractId, label });
const proof = await buildProof(label, session.getResponseEncKey()); // the app's proof, bound to the response key
const out = await session.derive(proof);                             // 32 bytes
```

The output depends only on `(secret, contract, label)`; to separate users, put the user in the label and check it in the view. [`scenarios/prf-label-keys`](./scenarios/prf-label-keys) is an example app: it stores an Ed25519 public key per label, and the proof is that key's signature over `BCS(label) ‖ response_enc_key`. [`scenarios/test-pq-dkg-derive.ts`](./scenarios/test-pq-dkg-derive.ts) runs it end to end, including a proof replayed with another response key, which every node refuses. Bytes and rules: [`docs/auditor/wire-formats.md`](./docs/auditor/wire-formats.md) §3.

### Flows served by release-v5 networks

The guides below cover the threshold-IBE and threshold-VRF flows, scoped to a contract, account and label. Start with the guide that matches your flow:

| Guide | What it covers |
|-------|----------------|
| [`Aptos account access`](./docs/developers/app-developer-guide/ibe-aptos-basic.md) | Your Aptos contract decides whether Aptos account X can access object Y |
| [`Solana account access`](./docs/developers/app-developer-guide/ibe-solana-basic.md) | Your Solana program decides whether Solana account X can access object Y |
| [`Aptos off-chain identity access`](./docs/developers/app-developer-guide/ibe-aptos-custom.md) | Your Aptos contract decides whether off-chain identity X can access object Y |
| [`Solana off-chain identity access`](./docs/developers/app-developer-guide/ibe-solana-custom.md) | Your Solana program decides whether off-chain identity X can access object Y |
| [`Aptos-approved derivation`](./docs/developers/app-developer-guide/vrf-aptos.md) | Your Aptos contract decides who can derive values for a given contract, account, and label |

The full guide index is at [`docs/developers/app-developer-guide`](./docs/developers/app-developer-guide).

---

## Operator Guide

Joining a network requires coordination with the **existing committee**, which votes to admit you. The **deployment operator** shares the deployment blob (the core address and RPC settings) but has no say in admission.

```
Node operator                         Deployment operator / committee
────────────────────────────────      ─────────────────────────────────
                                      (1) Deployment operator shares the
                                          deployment blob:
                                          { rpcUrl, aceAddr (core),
                                            rpcApiKey?, gasStationKey? }

(2) `pnpm dev node new` — paste blob;
    wizard generates the account
    key and prints a docker/gcloud
    command to start the node

(3) Add a state store, peer port
    and peer endpoint to the command
    (--state-store, --peer-port,
    --peer-endpoint) and start the
    node: it registers its endpoints
    on-chain. Share the account
    address with the committee

                                      (4) A committee member:
                                          `pnpm dev proposal new` —
                                          proposes adding the node

                                      (5) Other members:
                                          `pnpm dev proposal review`
                                          (or `proposal vote <session>`)
                                          until n − f have voted

(6) The epoch change runs; the node
    joins the committee and receives
    its shares
```

To deploy a new network, or to deploy, vet and switch to a new version, see [`docs/operators/deployment.md`](./docs/operators/deployment.md).

**Install**

The CLI isn't on npm yet. Clone the repo and install dependencies.

Requires **Node.js ≥ 22**. `@aptos-labs/ace-sdk` is ESM-only and peers `@aptos-labs/ts-sdk@^8.0.2` (CommonJS `require` and Node 20 are not supported).

> **Solana:** a network deployed from this repository serves Aptos apps only; the node has no Solana configuration. The Solana SDK flows and examples need a release-v5 network.

```bash
git clone git@github.com:aptos-labs/ace.git
cd ace
pnpm install
```

All CLI commands below run as `pnpm dev <subcommand>` from the `cli/` directory:

```bash
cd cli
pnpm dev <subcommand>
```

To update later: `git pull && pnpm install`.

**Onboard a new node**

```bash
pnpm dev node new
```

The guided wizard asks for the deployment blob, generates the node's account key, and prints the `docker run` or `gcloud run deploy` command to start the node (or starts a local build). Add a state store ([`docs/operators/state-store.md`](./docs/operators/state-store.md)), the peer port and the peer endpoint to that command ([`docs/operators/deployment.md`](./docs/operators/deployment.md) §6); the node registers its user and peer endpoints on-chain when it starts. At the end the wizard prints your **account address** and endpoint — send them to the committee (or, for the first committee, to the deployment operator).

**Useful commands**

```bash
pnpm dev network-status [-w]              # core, running version, committee, epoch, proposals
pnpm dev node status    [-w]              # your node's registration and key state
pnpm dev proposal new [file] [--next-version <addr>]   # propose an epoch spec (committee members)
pnpm dev proposal review [-s <session>]   # review and vote on a proposal (interactive TUI)
pnpm dev proposal vote <session> [-y]     # vote for a proposal by its voting session address
pnpm dev node edit                        # update image, API key, or gas station key
pnpm dev node log [--since <t>] [--until <t>] [-w]   # stream or query node logs
pnpm dev node ls                          # list saved node profiles
pnpm dev node delete <alias>              # delete a saved node profile
pnpm dev node default <alias>             # set the default node profile

# Versions (anyone deploys; every committee member vets before voting)
pnpm dev version deploy --seed <seed>     # deploy a version; prints its address (requires tagged clean commit)
pnpm dev version vet <addr>               # check a version against the local sources

# Deployment operator
pnpm dev deployment new                   # core, first version and genesis (requires tagged clean commit)
pnpm dev deployment edit                  # edit RPC URL, API keys, alias of a deployment profile
pnpm dev deployment ls                    # list deployment profiles
pnpm dev deployment delete <alias>        # delete a deployment profile (local-only)
pnpm dev deployment default <alias>       # set the default deployment profile
```

`proposal new`, `proposal review` and `proposal vote` vet a proposed version switch before backing it (`--skip-version-vetting` overrides this, with a warning).

**Fullnodes** *(optional for testing, recommended for production)*

> ⚠️ Nodes that rely on a shared RPC endpoint inherit its trust assumptions — a malicious provider could return false permission results.

- **Aptos:** See [Run a public fullnode](https://aptos.dev/network/nodes/full-node)

**Persistent state store** *(required for a committee member)*

The maintainer keeps the node's per-epoch seeds and shares in a store selected with `--state-store <url>`. The supported backends are `file://`, `sqlite://`, `redis://`, `postgres://`, and `s3://`; all but `file://` are cargo features of `network-node`. The store must not be backed up. Without one, the node only maintains the network and holds no secrets. See [`docs/operators/state-store.md`](./docs/operators/state-store.md) for URL formats, permissions, the no-backup rule, and what happens on state loss.

---

## Examples

All three examples use flows that release-v5 networks serve; their localnet setup runs from a checkout of the `release-v5` branch.

| Example | Flow | Chain | Network | Description |
|---------|------|-------|---------|-------------|
| [tutorial-aptos](./examples/tutorial-aptos) | Basic | Aptos | release-v5 | Step-by-step tutorial — a minimal pay-to-download marketplace; demonstrates per-item label binding. One faucet click for Alice and go. |
| [presigned-access-aptos](./examples/presigned-access-aptos) | Custom + VRF | Aptos | release-v5 | Pre-signed access grants backed by ACE VRF-derived per-blob keys |
| [pay-to-download-solana](./examples/pay-to-download-solana) | Basic | Solana | release-v5 | Pay-to-download with Anchor programs |

The example app for this repository's post-quantum PRF is [`scenarios/prf-label-keys`](./scenarios/prf-label-keys) (see [Post-quantum PRF](#post-quantum-prf)).

## License

Apache 2.0
