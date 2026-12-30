# ACE

ACE lets smart contracts decide who gets a secret value, without any single party holding the secret.

> ⚠️ **Prototype**: ACE is currently a prototype and not yet ready for production use.

An app asks the ACE network for a value for a label of its choice; the network answers only if the app's Aptos module says yes, and only the asking client can read the answer. The same label always gives the same 32 bytes, and nobody can compute them without the network. Apps use them as keys:
- **Per-user encryption keys**: each user gets their own key, from any device, by proving control of their account.
- **Pay-to-decrypt**: Bob gets the key for Alice's album only after his payment is on chain.
- **Time-locked release**: the key for a story is released from January 1, 2027 on.
- **ZK-gated access**: the key is released to users who prove, with a zero-knowledge proof, that they are over 18.

The network is designed to stay secure against attackers with quantum computers.

This monorepo provides the Move packages (the core and the ACE contract), the node binary (`network-node`), the operator CLI, SDKs and examples.

**What a network deployed from this repository serves:** a post-quantum threshold PRF for Aptos apps. A client asks the network for a value derived from `(secret, app contract, label)` and attaches a proof; the nodes release their partials only if the app contract (the app's Aptos module) accepts the proof, and the client combines them. The network does not authenticate users: the app decides. The SDK also contains threshold-IBE encryption and threshold-VRF flows (Aptos and Solana); release-v5 ACE networks serve those (see the `release-v5` branch).

## Design Overview

### Roles

| Role | Responsibility |
|------|---------------|
| **App developer** | Deploys the app contract, an Aptos module whose view `on_ace_prf_request(label, response_enc_key, proof)` decides which requests are served; integrates the SDK |
| **End user** | Gets a proof the app accepts, over the request's response key |
| **Node operator** | Runs a node for a committee member: holds a share of every secret and answers permitted requests |
| **Committee** | The current nodes. Admits and removes nodes, creates and drops secrets, and switches the network to a new ACE contract, by proposals that need `n − f` votes |
| **Deployment operator** | Publishes the core and runs genesis once. Holds no power afterwards |

### Trust Assumptions

- **Threshold:** a committee of `n` (4 to 20) tolerates `f = ⌊(n−1)/3⌋` faulty nodes. A secret's threshold is `t = f + 1`: no `f` nodes learn it or can answer a request on their own, and a client accepts a value only if `t + f` responses agree on it.
- **The app module is truth:** nodes trust the app's view result. The security of an app reduces to the correctness of its module and the integrity of the chain. The module must bind the request's response key in its proof check; otherwise a node that served a request can replay the proof to the others with its own key and learn the output.
- **Nodes run their own fullnodes** (in production): a node that relies on a shared RPC endpoint inherits the trust assumptions of that provider.
- **Nobody else controls the on-chain code:** the core and every ACE contract are immutable; switching ACE contracts is a committee vote ([`docs/operators/deployment.md`](./docs/operators/deployment.md)).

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

A deployment is one **core** (at the deployment operator's account) and a chain of **ACE contracts**. An ACE contract is the set of ACE protocol packages at one address; the core points at the ACE contract that runs the network. Nodes and clients hold only the core address and read the running ACE contract through it. A new ACE contract is deployed by anyone, vetted by each committee member against the source at its release tag, and takes over when a proposal naming it completes its epoch change. See [`docs/operators/deployment.md`](./docs/operators/deployment.md) and [`docs/auditor/protocols.md`](./docs/auditor/protocols.md) §2.

---

## Project Structure

| Package | Description |
|---------|-------------|
| [`contracts`](./contracts) | Move packages: `core`, and the packages of an ACE contract (`network`, `voting`, `pq-vss`, `pq-recon`, `pq-dkg`, `pq-dkr`, `secret-usage`, `pke`) |
| [`worker-components`](./worker-components) | Rust: `network-node` (the node), `pilvi` (post-quantum VSS and PRF), `vss-common`, `state-store` |
| [`cli`](./cli) | Operator CLI (`ace`): deployments, ACE contracts, nodes, proposals |
| [`ts-sdk`](./ts-sdk) | TypeScript SDK (`@aptos-labs/ace-sdk`) |
| [`rust-sdk`](./rust-sdk), [`python-sdk`](./python-sdk) | Rust and Python SDKs (threshold-IBE and threshold-VRF flows, served by release-v5 networks) |
| [`scenarios`](./scenarios) | Localnet end-to-end tests: each PQ protocol on its own (VSS, dual VSS, DKG, DKR, reconstruction, epoch change), derivation after DKG and DKR, fault tolerance, ACE contract switch, full lifecycle |
| [`test-fixtures`](./test-fixtures) | Cross-implementation test vectors |
| [`docs/auditor`](./docs/auditor) | Protocol specifications (cryptography, trust model, protocols, wire formats) — start here for audit |
| [`docs/operators`](./docs/operators) | Deployment, ACE contracts and the node's state store |
| [`docs/developers/app-developer-guide`](./docs/developers/app-developer-guide) | App developer guide |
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

The output depends only on `(secret, app contract, label)`; to separate users, put the user in the label and check it in the view. [`examples/private-notes-aptos`](./examples/private-notes-aptos) is a complete app. The guide, [`docs/developers/app-developer-guide/pq-prf-aptos.md`](./docs/developers/app-developer-guide/pq-prf-aptos.md), covers writing the view, binding the response key, choosing labels, the SDK calls, errors, and what happens to outputs across epochs and ACE contract switches. Bytes and rules: [`docs/auditor/wire-formats.md`](./docs/auditor/wire-formats.md) §3.

### Threshold IBE and threshold VRF

The SDK's threshold-IBE and threshold-VRF flows (Aptos and Solana) are served by release-v5 networks; their guides and example apps are on the `release-v5` branch.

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

(2) `ace node new` — paste blob;
    the wizard generates the account
    key, sets the state store and
    both endpoints, and starts the
    node (or prints the docker /
    gcloud command that does)

(3) The node registers its user and
    peer endpoints on chain when it
    starts. Share the line the wizard
    prints last, `<address> <user
    endpoint>`, with the committee

                                      (4) A committee member:
                                          `ace proposal new` —
                                          proposes adding the node

                                      (5) Other members:
                                          `ace proposal review`
                                          (or `proposal vote <session>`)
                                          until n − f have voted

(6) The epoch change runs; the node
    joins the committee and receives
    its shares
```

To deploy a new network, or to deploy, vet and switch to a new ACE contract, see [`docs/operators/deployment.md`](./docs/operators/deployment.md).

**Install**

The CLI isn't on npm yet. Clone the repo, install dependencies and build the SDK the CLI uses.

Requires **Node.js ≥ 22**. `@aptos-labs/ace-sdk` is ESM-only and peers `@aptos-labs/ts-sdk@^8.0.2` (CommonJS `require` and Node 20 are not supported).

> **Solana:** a network deployed from this repository serves Aptos apps only; the node has no Solana configuration. The SDK's Solana flows need a release-v5 network (see the `release-v5` branch).

```bash
git clone git@github.com:aptos-labs/ace.git
cd ace
pnpm install
pnpm --filter @aptos-labs/ace-sdk build
```

Then define `ace`, from the repository root:

```bash
alias ace="$PWD/cli/node_modules/.bin/tsx $PWD/cli/src/index.ts"
```

`ace` runs the CLI from this checkout's sources, from any directory; relative paths (a proposal file, say) are read from the directory you run it in. To keep it, put the same line in your shell profile with `$PWD` replaced by the checkout's path. All commands below are written as `ace …`.

To update later: `git pull && pnpm install && pnpm --filter @aptos-labs/ace-sdk build`.

**Onboard a new node**

```bash
ace node new
```

The guided wizard asks for the deployment blob and a runtime (Cloud Run, Docker, a local build, or metadata only), generates the node's account key, sets its state store and its user and peer endpoints, and starts the node (or prints the `docker run` or Cloud Run deploy script that does). The node registers both endpoints on chain when it starts, also before genesis. At the end the wizard prints `<account address> <user endpoint>`: send that line to the committee (or, for the first committee, to the deployment operator). Runtimes, ports and defaults: [`docs/operators/deployment.md`](./docs/operators/deployment.md#runtimes); stores: [`docs/operators/state-store.md`](./docs/operators/state-store.md).

**Useful commands**

```bash
ace network-status [-w]              # core, running ACE contract, committee, epoch, proposals
ace node status    [-w]              # endpoints (profile vs on chain), state store, registration and key state
ace proposal new [file] [--next-contract <addr>]   # propose an epoch spec (committee members)
ace proposal review [-s <session>]   # review and vote on a proposal (interactive TUI)
ace proposal vote <session> [-y]     # vote for a proposal by its voting session address
ace node edit                        # update image, state store, endpoints, ports, keys; restart or redeploy
ace node log [--since <t>] [--until <t>] [-w]   # stream or query node logs
ace node ls                          # list saved node profiles
ace node delete <alias>              # delete a saved node profile
ace node default <alias>             # set the default node profile

# ACE contracts: the protocol packages the core points at (anyone deploys; every committee member vets before voting)
ace contract deploy --seed <seed>    # deploy an ACE contract; prints its address (requires tagged clean commit)
ace contract vet <addr>              # check an ACE contract against the local sources

# Deployment operator
ace deployment new                   # core, first ACE contract and genesis (requires tagged clean commit)
ace deployment edit                  # edit RPC URL, API keys, alias of a deployment profile
ace deployment ls                    # list deployment profiles
ace deployment delete <alias>        # delete a deployment profile (local-only)
ace deployment default <alias>       # set the default deployment profile
```

Vetting is each committee member's own step: run `ace contract vet <addr>` before proposing or voting for an ACE contract switch. `proposal new`, `proposal review` and `proposal vote` show the switch and that command; they do not vet.

**Fullnodes** *(optional for testing, recommended for production)*

> ⚠️ Nodes that rely on a shared RPC endpoint inherit its trust assumptions — a malicious provider could return false permission results.

- **Aptos:** See [Run a public fullnode](https://aptos.dev/network/nodes/full-node)

**Persistent state store** *(required for a committee member)*

The maintainer keeps the node's per-epoch seeds and shares in a store selected with `--state-store <url>`; `ace node new` sets one for every runtime. The supported backends are `file://`, `sqlite://`, `redis://`, `postgres://`, and `s3://`; all but `file://` are cargo features of `network-node`, and published images include them all. The store must not be backed up. Without one, the node only maintains the network and holds no secrets. See [`docs/operators/state-store.md`](./docs/operators/state-store.md) for URL formats, permissions, the no-backup rule, and what happens on state loss.

---

## Examples

| Example | What it shows |
|---------|---------------|
| [`examples/private-notes-aptos`](./examples/private-notes-aptos) | A per-account encryption key: the label names the user, the proof is the user's signature over the label and the response key, checked against the account's authentication key. Move tests, a TypeScript client, and an end-to-end run on a local network |
| [`scenarios/prf-label-keys`](./scenarios/prf-label-keys) | The app used by the scenarios: an admin registers an Ed25519 key per label, and the proof is that key's signature |

Example apps for the flows release-v5 networks serve are on the `release-v5` branch.

## License

Apache 2.0
