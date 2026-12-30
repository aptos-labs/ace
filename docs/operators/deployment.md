# Deploying, Vetting and Switching ACE Contracts

An ACE deployment is one **core** and a chain of **ACE contracts**. The core is a tiny package at the deployment operator's account $C$ that points at the ACE contract that runs the network; its address never changes. An ACE contract is the full set of ACE protocol packages (`pke`, `secret-usage`, `pq-vss`, `pq-recon`, `pq-dkg`, `pq-dkr`, `voting`, `network`) at its own address $X$. Everyone (nodes, SDKs, the CLI) holds only $C$. The design is in [`../auditor/protocols.md`](../auditor/protocols.md) §2, which calls an ACE contract a *version*; so do the node's log lines and the SDKs. (An app's own Move module, which decides its requests, is its *app contract*: see the [app developer guide](../developers/app-developer-guide/pq-prf-aptos.md).)

The commands below use the operator CLI `ace`; the root [`README.md`](../../README.md#operator-guide) shows how to set it up from a checkout.

## Roles

| Role | Does | Holds afterwards |
|---|---|---|
| Deployment operator | Publishes the core at its account $C$, deploys the first ACE contract, runs genesis | Nothing over the network: the core accepts changes only from the current ACE contract |
| ACE contract deployer | Anyone: deploys an ACE contract $X$ | Nothing: $X$'s key is zeroed when its last package is published |
| Committee | Proposes and votes on epoch specs, including which ACE contract runs next | The network: every change, including an ACE contract switch, needs $n - f$ votes |
| Node operator | Runs `network-node` for a committee member (set up with `ace node new`). The node registers its user and peer endpoints (`ace_core::worker_config`) when it starts, and its epoch key with every epoch change it takes part in | Its node's account key and state store |

## Before you start

- The aptos CLI on `PATH`. Write down its version (`aptos --version`): anyone who vets your ACE contract needs the same one.
- A clean checkout at a release tag (`vX.Y.Z`). `ace deployment new` and `ace contract deploy` refuse anything else, so that anyone can check out the tag and rebuild the same bytecode. `ACE_DEPLOYMENT_NEW_SKIP_TAG_CHECK=1` relaxes this for local experiments only (an untagged commit then takes its release number from `NEXT_RELEASE`).
- Every published `Move.toml` carries the release number and a `# ace-build: <tag> <commit>; <aptos --version>` line, stored on chain with the package. `ace contract vet` prints it.

## 1. Genesis: core and first ACE contract

Run `ace deployment new`. The wizard:

| Step | What happens |
|---|---|
| 1 | Release preflight (clean tree at a release tag) |
| 2 | Asks for the network and the operator key. Funds the operator account $C$ from the network's faucet if it has one; otherwise asks you to send about 5 APT and waits for it |
| 3 | Publishes the `core` package at $C$ (`ace_core = C`). Skipped if $C$ already has an uninitialized core; refused if $C$ already runs a deployment |
| 4 | Deploys the first ACE contract with seed = the release tag and 2 APT for its publish gas ([§2](#2-deploy-an-ace-contract)) |
| 5 | Optional Geomi API and gas-station keys; prints the deployment blob `{ rpcUrl, aceAddr, rpcApiKey?, gasStationKey? }` for node operators (`aceAddr` is $C$) |
| 6 | Asks for the first committee and the epoch duration, then submits `C::core::initialize(X, genesis handoff)` and `X::network::activate()` |
| 7 | Saves the deployment profile (`aceAddr` = $C$) in `~/.ace/config.json`. It holds the operator key: keep the file safe |

**The first committee** is entered as one `<account address> <user endpoint>` per line: the line each member's `ace node new` prints when it finishes ([§6](#runtimes)).

| Rule | Limit |
|---|---|
| Committee size | 4 to 20 distinct addresses |
| User endpoint | `http://` or `https://`, at most 256 bytes |
| Epoch duration | at least 30 seconds |

The user endpoints you enter go into the genesis handoff: they are the endpoints clients use in epoch 0. The genesis handoff has epoch 0 and no secrets and no keys. Every node, first committee included, registers its user and peer endpoints in `ace_core::worker_config` when it starts. `register_endpoints` is in the core, so it works before genesis: node operators start their nodes once they have the blob (step 5), while the wizard waits for the committee (step 6). The first secret comes from a proposal with `new_secrets` ([§4](#4-switch-ace-contracts-and-other-epoch-changes)).

> `core::initialize` runs once and does not check the handoff. If `X::network::activate()` then rejects it, the core can never be used; a new deployment needs a new operator account. The wizard validates the committee and duration before it submits.

**Raw transactions**, if you do not use the wizard:

```sh
# 1. Core at the operator account C.
aptos move publish --package-dir contracts/core --named-addresses ace_core=<C> \
  --private-key <C key> --url <rpc> --assume-yes --skip-fetch-latest-git-deps
# 2. First ACE contract X: see §2.
# 3. Genesis. <handoff> is the BCS of `Handoff::V1` (wire-formats §4.4), e.g. from the
#    TS SDK: networkView.Handoff.genesis({ nodes, endpoints, epochDurationSecs, startTimeMicros }).
aptos move run --function-id <C>::core::initialize --args address:<X> hex:<handoff> --private-key <C key> --url <rpc>
aptos move run --function-id <X>::network::activate --private-key <any key> --url <rpc>
```

## 2. Deploy an ACE contract

Anyone can deploy an ACE contract; it does nothing until the committee votes it in.

```sh
ace contract deploy --seed <seed> [--core <C>] [--fund <apt>] [-y] [-p <profile>] [-a <account>]
```

| Option | Meaning |
|---|---|
| `--seed` | Resource-account seed. One ACE contract per deployer and seed. Use the release tag, or a tag plus a suffix |
| `--core` | The deployment's core address (default: the profile's `aceAddr`) |
| `--fund` | APT moved to $X$ for its publish gas (default 2). What is left stays at $X$ forever |
| `-p`, `-a` | Node or deployment profile whose account deploys (default profile otherwise) |
| `-y` | No confirmation prompt |

It prints the ACE contract address $X$ = SHA3-256(deployer ‖ seed ‖ `0xFF`). Running it again with the same seed resumes a deployment that stopped half-way, or reuses a finished one.

**Raw steps** (what the command runs):

1. `0x1::resource_account::create_resource_account_and_fund(seed, [], amount)`, signed by the deployer $D$. $X$ starts with $D$'s authentication key.
2. For each package in order, `pke`, `secret-usage`, `pq-vss`, `pq-recon`, `pq-dkg`, `pq-dkr`, `voting`, `network`:
   ```sh
   aptos move publish --package-dir contracts/<pkg> \
     --named-addresses ace=<X>,ace_core=<C>,deployer=<D> \
     --sender-account <X> --private-key <D key> --url <rpc> --assume-yes --skip-fetch-latest-git-deps
   ```
3. Publishing `network` takes $X$'s signer capability and zeroes its authentication key. Check `X::network::deployer()` = $D$.

## 3. Vet an ACE contract

Every committee member vets an ACE contract before backing a switch to it:

```sh
ace contract vet <X> [--core <C>] [-p <profile>] [-a <account>]
```

| Check | Passes when |
|---|---|
| Key | $X$'s authentication key is all zeros |
| Packages | `0x1::code::PackageRegistry` at $X$ lists exactly the eight ACE contract packages, each immutable |
| Code | Every module at $X$ equals, byte for byte, the module rebuilt from your local `contracts/` with `aptos move build-publish-payload` and `ace=X`, `ace_core=C`, `deployer=X::network::deployer()`; none missing, none extra |

It exits 1 if any check fails. Vetting is each member's own step: `ace proposal new`, `ace proposal review` and `ace proposal vote` do not vet. For a spec whose `contract` (the ACE contract it names) is not the current one they show the switch and the `ace contract vet <X>` command to run.

**Reproducing the build.** The rebuild matches only from the same sources and the same compiler:

1. Read the build line that vetting prints from $X$'s manifest (`release <version>; built with <tag> <commit>; aptos <version>`).
2. `git checkout <tag>` in a clean tree.
3. Install that exact aptos CLI version.
4. Run `ace contract vet <X>` again. The output names both your sources (`git describe`) and your aptos version.

**What vetting does not prove.**

- It shows that $X$ runs the sources at that tag. It does not review those sources.
- It cannot show that $X$'s epoch change works. An ACE contract whose epoch change is broken can never hand over to a fixed one: the switch away from it runs in its own code. **Every ACE contract must complete a full epoch change on a test network before a committee votes it in**, ideally one that reshares a secret and changes the committee.

## 4. Switch ACE contracts (and other epoch changes)

An ACE contract switch is an ordinary epoch change whose spec names another ACE contract.

1. **Test first.** Deploy $X$ on a test deployment, switch to it, and let it complete a full epoch change there.
2. **Propose.** A current committee member vets $X$ (§3), then runs `ace proposal new --next-contract <X>`, edits the template (committee, epoch duration, secrets to keep, new secrets) and saves. Or `ace proposal new <file.toml>` with `contract = "<X>"` in the file. The proposal counts as the proposer's vote. One proposal per node per epoch, none while an epoch change runs.
3. **Vote.** The other members each vet $X$ (§3), then run `ace proposal review` (interactive) or `ace proposal vote <session>`. The proposal passes with $n - f$ votes, $f = \lfloor (n-1)/3 \rfloor$.
4. **Epoch change.** The whole epoch change (DKG for new secrets, DKR for kept ones) runs in the current ACE contract. If it FAILS, nothing switches and the network stays in the current epoch and ACE contract.
5. **Handover.** When it is DONE, the current ACE contract starts the new epoch, records $X$ as its successor and calls `core::update`: $C$ now points at $X$ with the handoff of the new epoch.
6. **Activation.** Every committee member's node submits `X::network::activate()` until it sees $X$ active (the first one wins; the others' `E_ALREADY_ACTIVE` aborts are ignored); anyone else may submit it too. From then on $X$ is live and the old ACE contract accepts no transactions.

`ace network-status [-w]` shows the core, the running ACE contract and its release, and, during an epoch change, the next ACE contract (marked `(contract switch)` when it differs).

## 5. What node operators see

Nothing to do: no restart, no configuration change. The node reads through the core every iteration (every 5 seconds). Its log calls an ACE contract a *version*.

| Log line | Meaning |
|---|---|
| `version <X> runs the network` | Normal operation on ACE contract $X$ |
| `version <X> is current but not activated: using its handoff until it is` | After a handover, before activation. The node keeps serving requests with the keys and shares of the current epoch change |
| `activated version <X>` | This node submitted the activation of ACE contract $X$ |
| `no state store: maintaining the network only (no PQ secrets)` | Started without `--state-store`: the node only activates and touches the network |

Requests are served throughout: envelopes and shares are named by epoch change, not by ACE contract, and the handoff carries the current and previous epoch change and the epoch keys.

**Endpoints.** A node's endpoints are a long-term resource under its own account (`ace_core::worker_config`, in the core, so it does not depend on the ACE contract). A node with a state store registers them at startup when they differ from what is registered (`--user-endpoint` / `ACE_USER_ENDPOINT`: where clients send requests; `--peer-endpoint` / `ACE_PEER_ENDPOINT`: where the other nodes pull what its protocols serve), and a change is a restart with the new ones (`ace node edit` restarts or redeploys the node). The handoff carries the user endpoints the new committee had registered when the epoch was set up. The epoch key is registered with each epoch-change attempt, so a node outside the committee needs nothing on chain but its endpoints, registered when it starts, before it is proposed.

## 6. Node flags

| Flag | Env / `ACE_CONFIG_JSON` key | Meaning |
|---|---|---|
| `--mode` | | `monolith` (default), `maintainer` or `handler` |
| `--ace-deployment-addr` | | **The core address $C$**, never an ACE contract address |
| `--ace-deployment-api` | | Aptos fullnode of the deployment's chain |
| `--ace-deployment-apikey` | `ACE_DEPLOYMENT_APIKEY` / `deploymentApiKey` | Its API key |
| `--ace-deployment-gaskey` | `ACE_DEPLOYMENT_GASKEY` / `deploymentGasKey` | Gas-station key for sponsored transactions |
| `--account-addr` | | The node's account |
| `--account-sk` | `ACE_ACCOUNT_SK` / `accountSk` | Its Ed25519 key. Prefer the env or JSON form |
| `--state-store` | `ACE_STATE_STORE` / `stateStore` | Required for a committee member to hold secrets, and in handler mode: the maintainer writes it, the handler reads it ([`state-store.md`](./state-store.md)) |
| `--port` | | The user port: `POST /` (monolith, handler) |
| `--peer-port` | | The peer port: the maintainer data server (maintainer, monolith). What the protocols serve the other nodes, and the maintainer's `/healthz` and `/status`. Required in maintainer mode and with a state store |
| `--user-endpoint` | `ACE_USER_ENDPOINT` / `userEndpoint` | The URL clients reach the user port at. Required with a state store |
| `--peer-endpoint` | `ACE_PEER_ENDPOINT` / `peerEndpoint` | The URL the other nodes reach the peer port at. Required with a state store; must be reachable from outside |
| `--max-concurrent` | | Concurrent request limit; beyond it `429` |
| `--aptos-<chain>-api`, `--aptos-<chain>-apikey` | `ACE_APTOS_<CHAIN>_APIKEY` | Fullnodes the request verifier queries (`mainnet`, `testnet`, `localnet`, `shelbynet`, `shelby-private-beta`) |

**State store.** `ace node new` sets one for every runtime ([`state-store.md`](./state-store.md)):

- **Local build, Docker.** Default: a fresh `file://` directory `~/.ace/state/<alias>` (named after the account when there is no alias). Docker mounts it into the container at the same path. Other backends work too: a local build compiles in the backend's cargo feature; Docker needs an image that has it ([Images](#images)).
- **GCP Cloud Run.** Required, and `redis://`, `postgres://` or `s3://`: the Handler and the Maintainer run on different machines and both open it. For example GCS through its S3 API, with an HMAC key passed as `--s3-access-key-id` and `--s3-secret-access-key` ([`state-store.md`](./state-store.md#cloud-run-and-gcs)). Without `--state-store` the CLI prints the `gcloud` commands that create such a bucket and key, and creates nothing. The URL and the keys are kept in Secret Manager.
- **Metadata only.** Required. The CLI only records it; the command it prints reads it from `ACE_STATE_STORE`.

The CLI refuses a store that another node profile already uses.

### Runtimes

`ace node new` generates the node's account and sets its state store and both endpoints. Before it starts the node it makes sure the account can pay for transactions (a faucet, a gas station key, or it waits for you to send APT): the node registers both endpoints by transaction when it starts. Then it starts the node, or prints the `docker run` / Cloud Run deploy script and offers to run it. It ends by printing `<account address> <user endpoint>`: give that line to the deployment operator (first committee, [§1](#1-genesis-core-and-first-ace-contract)) or to the committee member who proposes adding the node.

| Runtime | Processes | Ports | User endpoint (default) | Peer endpoint (default) |
|---|---|---|---|---|
| Local build (`--platform local`) | One monolith, built from `--repo-path` (default: this checkout) and started in the background; the CLI waits for the peer endpoint's `/healthz` | `--port`, `--peer-port` | `http://127.0.0.1:<port>` | `http://127.0.0.1:<peer port>` |
| Docker (`--platform docker`) | One monolith container (`--container-name`), both ports published at the same numbers | `--port`, `--peer-port` | `http://127.0.0.1:<port>` | `http://host.docker.internal:<peer port>` |
| GCP Cloud Run (`--platform gcp`, microservices) | A Handler service and a Maintainer service | 8080 in each | The Handler's URL | The Maintainer's URL |
| Metadata only (`--mode metadata-management-only`) | Whatever the operator runs | 8080 (user), 8081 (peer) in the printed command | Required | Required |

- **Ports on this machine.** By default the lowest free pair from 19000. The CLI skips ports that other node profiles use, and ports where the port itself or port + 1000 is busy: the node also takes port + 1000 on loopback for its admin status.
- **Docker.** The container gets `--add-host=host.docker.internal:host-gateway`, so the default peer endpoint works only between nodes on one machine (a local test network). For nodes elsewhere, set `--user-endpoint` and `--peer-endpoint` to URLs that reach the published ports. For an `s3://` store, `docker run` passes `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` from its own environment.
- **Metadata only.** `--state-store`, `--user-endpoint` and `--peer-endpoint` are required. The printed monolith command names the environment variables that hold its secrets (`ACE_ACCOUNT_SK`, `ACE_STATE_STORE`, API keys) instead of their values; `ace node status --reveal` shows the values.

**Cloud Run.** A Cloud Run service exposes one port and a node serves two, so a Cloud Run node is two services. There is no Cloud Run monolith: `--platform gcp --mode monolith` is refused.

| Service | Serves | Instances |
|---|---|---|
| Handler (`--mode handler`) | `POST /`: its URL is the user endpoint. Reads keys and shares from the state store | 1 to `--handler-max-instances` (default 10) |
| Maintainer (`--mode maintainer --peer-port=8080`) | The peer endpoint; runs the protocols and registers both endpoints | Exactly 1 (min = max = 1) |

Both are public: clients call the Handler, the other nodes pull from the Maintainer. The deploy script:

1. Stores the node's secrets in Secret Manager: the account key, the state store URL and any API keys as one JSON (`ACE_CONFIG_JSON`), plus `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` for an `s3://` store. The services run as the project's default compute service account, which the script lets read them. The script names the secrets but never holds their values.
2. Deploys the Handler. Its URL is the user endpoint.
3. Sets the peer endpoint to the Maintainer's predictable URL, `https://<maintainer service>-<project number>.<region>.run.app`, known before the Maintainer exists.
4. Deploys the Maintainer with both endpoints.
5. Retries `curl <peer endpoint>/healthz` up to 10 times, 3 seconds apart, and fails if it never answers.

When the deployment's fullnode, a `--chain-rpc-json` fullnode or the state store host is private (an RFC 1918 address or a `*.internal` name), both services get Direct VPC egress (`--network=default --subnet=default --vpc-egress=private-ranges-only`).

When Cloud Run redeploys the Maintainer (`ace node edit`, a new image), it starts the new revision before it stops the old one, so for a short time two Maintainers share the store, which [`state-store.md`](./state-store.md) says never to allow. Redeploy the Maintainer while no epoch change runs (`ace network-status`).

#### Images

A Docker or Cloud Run node needs an image of this checkout's major release: a node of another major cannot run this release's ACE contract. `ace node new` defaults to the newest published `aptoslabs/ace-node` image whose tag is `X.Y.Z` with the major of this checkout's release (the release tag at HEAD, else `NEXT_RELEASE`); `ace image ls` lists the published tags. When there is none, the form's `image` is empty and must be set, and without the editor `--image` is required. To build an image, from the repository root:

```sh
docker build -f worker-components/network-node/Dockerfile \
  --build-arg NETWORK_NODE_FEATURES=state-store-all -t <image> .
```

A Docker node can run it from the local image store; for Cloud Run, push it to a registry Cloud Run can pull from. `ace node edit` keeps the node's image unless you change it.

Published images are built with `NETWORK_NODE_FEATURES=state-store-all`, so they include every state store backend. A custom image needs `--build-arg NETWORK_NODE_FEATURES=…` for any store other than `file://` ([`state-store.md`](./state-store.md#backends-and-build-features)).

#### Checking a node

`ace node status` shows the profile's user and peer endpoints next to the ones registered on chain (`✓ registered`, or `✗ registered: <on chain>` when they differ), the state store's backend and URL with the password and query hidden (`--reveal` shows all), committee membership, and whether the current epoch lists the node's endpoint and key. `ace node ls` shows both endpoints of every profile.

### Running one protocol session by itself

A PQ session lists the key of every holder, and each holder's endpoint is a resource of its account, so one protocol can run without a network around it (the core, and the holders' endpoints, must exist). This is how the per-protocol scenarios (`test-pq-vss-protocol`, `test-pq-dual-vss-protocol`, `test-pq-dkg-protocol`, `test-pq-dkr-protocol`, `test-pq-recon-protocol`, `test-pq-epoch-change-protocol`) work, and how to debug a single session. Each protocol has its own command:

| Command | This node's part | Flags (besides the common ones) |
|---|---|---|
| `network-node pq-vss-dealer` | The dealer of a `pq_vss` session: commit, serve the ciphertexts, reveal | `--vss-session` |
| `network-node pq-vss-recipient` | A holder of a `pq_vss` session (single or dual): pull its ciphertext(s), verify, store, ACK | `--vss-session`, `--pke-dk` |
| `network-node pq-dkg` | Dealer and holder of every VSS session of a `pq_dkg` session | `--dkg-session`, `--pke-dk` |
| `network-node pq-dkr-src` | An old holder of a `pq_dkr` session: deal, hold, take part in the reconstruction | `--dkr-session`, `--prev-session`, `--pke-dk` |
| `network-node pq-dkr-dst` | A new holder of a `pq_dkr` session: hold, fetch the public masked secret, derive and ACK | `--dkr-session`, `--pke-dk` |
| `network-node pq-recon` | A holder of a `pq_recon` session: aggregate, reconstruct, vote, serve the result | `--recon-session` |
| `network-node pq-epoch-change` | One committee's side of an epoch-change attempt: register the epoch key, run the DKGs and DKRs it creates, until it is over | `--epoch-change-session`, `--role source\|incoming` (`--register` with `source`) |

The common flags are `--ace-deployment-api`, `--ace-deployment-apikey`, `--ace-deployment-addr` (the deployment's core address; the node reads which ACE contract runs the network from it), `--account-addr`, `--account-sk`, `--state-store` and `--peer-port` (the port of the maintainer data server, for the commands that serve: the dealer, `pq-dkg`, `pq-dkr-src`, `pq-recon`, `pq-epoch-change`; they and the protocols they start serve there, and the peer endpoint the node registered must reach it). Every command also takes `--tag` and `--old-tag` (the latter for material derived from an old share: a DKR's old holders, the first segment of a dual VSS session): opaque strings a maintainer erases the command's material by. A parent protocol passes its own tags to the protocols it starts; a command run by hand needs none and its material is then never erased by the maintainer. `--pke-dk` is the decryption key of the key the session lists for the node (`pke.DecryptionKey.toBytes()`, hex). Everything else (a holder's positions, the dealer and its endpoint, the commitments, the sources of a reconstruction) the commands read from the session. A protocol that contains others runs them in its own process, the same way the commands above do: `pq-dkg` runs the dealer and holders of its VSS sessions, `pq-dkr-src` runs those and `pq-recon`. A process serves one account, with one state store and one peer port: the protocols it runs share them. A command that serves keeps serving peers until it is stopped. The sessions are created by `pq_vss::new_session_entry` / `new_dual_session_entry`, `pq_dkg::new_session_entry` and `pq_dkr::new_session_entry`, which take the holders' keys as BCS `vector<Option<HolderInfo>>` (the endpoints come from `worker_config`); a DKR creates its dual VSS sessions and, when the dealing phase is over, its `pq_recon` session itself.

## 7. Reading rule (for any reader)

1. $X$ = `C::core::current()`.
2. `X::network::state_view_bcs()`. If $X$ is not activated yet (`X::network::is_active()` is false), use `C::core::handoff()` instead: it holds the epoch, committee, endpoints, epoch keys and secrets $X$ will import.
3. If the view names a `successor`, the core moved between the two reads: start again.

Never cache $X$ across reads. Send transactions to $X$; any other ACE contract aborts them. Formats: [`../auditor/wire-formats.md`](../auditor/wire-formats.md) §4.
