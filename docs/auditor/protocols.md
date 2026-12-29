# ACE Protocols

This document describes the network: the core and its versions, the committee and epoch state, epoch changes, voting, the post-quantum (PQ) secret protocols, and the request path that serves derivations. Byte layouts are in [`wire-formats.md`](./wire-formats.md); cryptographic primitives in [`cryptography/`](./cryptography/); terms in [`glossary.md`](./glossary.md).

> **Convention.** State-code values are the literal `u8` constants of the Move module (`STATE__*`). Abort codes are written as the full Move error code (`error::invalid_state(1)` = `0x30001`). Function signatures are abridged; see the source for full types.

---

## 1. Overview

### 1.1 What the network does

- A **committee** of 4 to 20 nodes holds **secrets**. Every secret is a key of the Pilvi distributed PRF over $R_q$ (`worker-components/pilvi/SPEC.md`), Shamir-shared among the committee with threshold $t = f + 1$, $f = \lfloor (n-1)/3 \rfloor$. Nobody ever holds a secret in the clear.
- A **client** asks every node for a partial evaluation at an input bound to `(secret, app contract, label)`. A node answers only if the app's contract approves the request's proof; ACE does not authenticate the requester. The client robust-decodes the partials into one 32-byte output (§7).
- The network runs in **epochs**. An **epoch change** reshares every retained secret to the next committee (`pq_dkr`) and creates new secrets (`pq_dkg`). It runs when the committee passes a proposal, or when the epoch's duration is over (same committee, every secret).
- The code that runs all this is a **version**: a set of immutable Move packages at one address. A fixed **core** records which version runs the network. The committee moves the network to another version by passing a proposal that names it (§2).

### 1.2 Roles

| Role | Who | What they do |
|------|-----|--------------|
| **App developer** | A team using ACE | Deploys an Aptos module with the `on_ace_prf_request` view (the access policy), which must bind the request's response key (§7); integrates the SDK. No protocol participation. |
| **Requester** | An end user (or their app) | Obtains a proof the app's view accepts, over the session's response key; runs the request path (§7). No on-chain action. |
| **Node operator** | Runs one node of the committee | Holds an Ed25519 account key, a state store and two endpoints. Registers its user and peer endpoints in `ace_core::worker_config` (a long-term resource of its account, replaced whenever they change) and one X-Wing key with every epoch change it takes part in, deals and receives shares in epoch changes, serves requests, proposes and votes. |
| **Deployment operator** | Whoever starts a deployment | Publishes the core at their account, deploys the first version and runs genesis (§2.9). Has no power over the network after genesis. |
| **Version deployer** | Anyone (usually a node operator) | Deploys a version at a resource account of their own (§2.6). Has no power over it after the deployment. |
| **Aptos chain** | Validators | Orders every transition, provides the clock, executes views truthfully. The chain is the trust anchor; see [`trust-model.md`](./trust-model.md). |

### 1.3 Why on-chain state machines

The sub-protocols are Move state machines: **off-chain nodes follow on-chain orchestration.**

- **Tamper-resistant transcript.** Every commitment, ACK, reveal and digest is a totally ordered, agreed-upon record. ACE needs no broadcast or agreement layer of its own.
- **State as instruction.** Nodes do not run their own copy of the protocol logic. Each reads the on-chain state and does what it says comes next ("this session is in RECIPIENT_ACK and my opening checks out: ACK it").
- **Incremental progress.** A transaction has bounded gas, so multi-step work (creating one sub-session per secret, uploading a reveal in chunks) is split over many calls. Anyone can `touch`; each call moves the state forward by one step.
- **The chain's clock.** Deadlines compare `timestamp::now_microseconds()` with recorded times. A chain halt stalls the clocks too: a liveness concern, not a safety one.

The cost is gas per protocol step and a dependency on the chain for liveness and ordering.

### 1.4 Map of packages

The core is one package. A version is eight packages, published in this order (each after its dependencies). Every package is immutable (`upgrade_policy = "immutable"`).

| Package (`contracts/…`) | Modules | Purpose |
|-------------------------|---------|---------|
| `core` (`AceCore`, address `ace_core`) | `core`, `worker_config` | Which version runs the network, and the handoff it was given (§2.1); each node's user and peer endpoints (`worker_config`, §6.5). Not part of a version. |
| `pke` | `pke`, `pke_xwing`, `pke_hpke_x25519_chacha20poly1305`, `pke_elgamal_otp_ristretto255` | Decoders for `EncryptionKey` / `Ciphertext`; no on-chain encryption. |
| `secret-usage` | `secret_usage` | `Secret`, `SecretRequest`, usage masks. |
| `pq-vss` | `pq_rq`, `pq_vss` | $R_q$ arithmetic; PQ VSS sessions, single and dual (§6.1, §6.2). |
| `pq-recon` | `pq_recon` | Reconstructs a sum of sharings among their holders (§6.4). |
| `pq-dkg` | `pq_dkg` | Creates a secret (§6.3). |
| `pq-dkr` | `pq_dkr` | Reshares a secret by mask-and-open (§6.4). |
| `voting` | `voting` | Threshold vote (§5). |
| `network` | `epoch_state`, `epoch_spec`, `epoch_change`, `handoff`, `network_view`, `network` | Committee, epoch, secrets, proposals (§3), epoch-change attempts (§4, §6.5), activation and handover (§2). Published last. |

---

## 2. Core and versions

### 2.1 The core and versions

A **deployment** is one core and a chain of versions. Readers (nodes, SDKs, the CLI) hold only the core address $C$.

**The core** (`ace_core::core`, published once at the deployment operator's account $C$):

```move
struct Core has key {
    current: address,     // the version that runs the network
    handoff: vector<u8>,  // what `current` was handed (§2.3); opaque to the core
}
```

| Function | Who | Effect | Aborts |
|---|---|---|---|
| `initialize(operator, first_version, initial_handoff)` (entry) | The signer at $C$, once | `current := first_version`, `handoff := initial_handoff` | `0x50001` not $C$; `0x80002` already initialized |
| `update(version, next, handoff)` (public) | The current version, with its own signer | `current := next`, `handoff := handoff` | `0x50003` signer is not `current`; `0x30004` not initialized |
| `current()`, `handoff()` (views) | Anyone | Read | `0x30004` before `initialize` |
| `initialized()` (view) | Anyone | Whether `initialize` ran | |

Each change emits `VersionChanged { previous, current }` (`previous = @0x0` at `initialize`). The core checks nothing about `first_version`, `next` or the handoff bytes: versions parse handoffs, and the committee decides which version to name (§2.7).

**A version $X$** is a resource account holding the eight packages of §1.4, built with the named addresses `ace = X`, `ace_core = C`, `deployer = D` (the account that created $X$). The `network` package is published last; its `epoch_state::init_module` takes $X$'s signer capability (`resource_account::retrieve_resource_account_cap`), which sets $X$'s authentication key to zero. From then on only the version's own code can sign for $X$ (`epoch_state::version_signer`).

A version owns its resources at $X$ (`epoch_state::Version`, `epoch_state::State`) and every session object it creates, including the registrations kept in its `epoch_change` sessions. Sessions stay with the version that created them; nothing is migrated except through the handoff.

**Life of a version.**

| Stage | `core::current()` | `State` at $X$ | `network::touch` / `new_proposal` | Views |
|---|---|---|---|---|
| Deployed | another address | no | abort `0x3000a` (so does `activate`) | readable; `state_view_bcs` aborts (no state) |
| Current, not activated | $X$ | no | abort `0x30001`; only `network::activate` succeeds | `state_view_bcs` aborts (no state) |
| Live | $X$ | yes | as usual | readable |
| Retired (handed over) | another address | yes | abort `0x3000a` | readable; `successor` names the next version |

Sessions check nothing about their version's stage, except `epoch_change::touch` (§2.4): a dealing, an ACK, a vote or a registration is accepted by a retired version's session under that session's own rules. Nothing reads such a session any more (the live version has its own), so the freeze would buy nothing; what must stop at a retired or not-yet-activated version is only what moves the network, and that is gated (§2.4).

### 2.2 Epoch specs and proposals

A proposal's content is an `epoch_spec::EpochSpec`, a BCS enum ([`wire-formats.md`](./wire-formats.md) §4.3):

```move
enum EpochSpec {
    V1 {
        version: address,                 // @ace: stay; another address: switch to it at DONE
        nodes: vector<address>,           // the next committee
        epoch_duration_secs: u64,
        secrets_to_retain: vector<address>,  // keypair ids of current secrets, reshared to `nodes`
        new_secrets: vector<SecretRequest>,  // one pq_dkg each
    }
}
```

- This version parses variant 0 only and rejects other indices and trailing bytes (`0x10001`). A later version may add variants. A proposal that moves away from this version is parsed and executed by this version, so it can use only this version's variants.
- There is no threshold input. The vote quorum is $n - f$ of the current committee, and every secret's threshold is $f + 1$ of its committee (§3.5).
- `network::new_proposal(proposer, spec_bcs, description, target_epoch)`: a current node proposes for the current epoch; the proposal counts as its vote (validation: §3.3). Other nodes vote with `voting::vote(voter, voting_session)`.
- One spec can change the committee, create and drop secrets, and switch versions at once. The whole epoch change runs in the current version; the switch happens only once it is DONE (§2.3). If the attempt FAILS, nothing switches.

### 2.3 Handoff and handover

A `handoff::Handoff` is what a version hands its successor: the state the successor cannot read itself, because the predecessor's resources have the predecessor's types. The genesis state is a handoff too ([`wire-formats.md`](./wire-formats.md) §4.4).

| Field (`V1`) | Content |
|---|---|
| `epoch`, `epoch_start_time_micros`, `epoch_duration_micros` | The epoch the successor continues |
| `nodes`, `endpoints` | The committee, and each node's user endpoint as `ace_core::worker_config` held it when `epoch_change` reached DONE (none if it had none; at genesis, the operator's list) |
| `epoch_change` | The epoch change that set up the epoch (`@0x0`: none) |
| `epoch_keys` | `epoch_keys[i]`: `nodes[i]`'s key registered with `epoch_change`, or none |
| `previous_epoch_change` | `epoch_change` of the epoch before (buffer window) |
| `secrets` | The secrets the committee holds (`Secret { keypair_id, session, expected_usage, note }`) |

**Handover.** When an epoch change whose spec names `next_version ≠ @ace` reaches DONE, `network::touch` first starts the new epoch in this version (§3.2), then:

1. sets `State.successor = next`;
2. builds the handoff of the new epoch from `State`: the committee with its endpoints and the keys it registered with `State.epoch_change`;
3. calls `core::update(version_signer, next, bcs(handoff))`.

From then on this version is retired (§2.1). Not handed over: proposals and voting sessions (an epoch change drops them anyway), registrations with other epoch changes, and sessions (they stay readable at the old version). A secret needs nothing more than its `Secret` record and the epoch change its holders stored their shares under, so a handed-over secret reshares like any other.

### 2.4 Activation and the live rule

`network` decides whether a version runs the network:

| Predicate | Definition |
|---|---|
| `is_current()` | `core::initialized() && core::current() == @ace` |
| `is_active()` | `State` exists at `@ace` (created once by `activate`) |
| live | both |

- `network::touch` and `network::new_proposal` require the version to be live (`0x3000a` if the core does not point at it, `0x30001` if it is not activated). They are what starts epoch changes and hands over, so a retired version can do neither.
- `epoch_change::touch` and `epoch_change::register` check liveness too, with `epoch_state`'s codes (`0x30001` not current, `0x30002` not activated). `network::touch` calls `epoch_change::touch` after its own check, so these codes show only when it is called directly.
- `epoch_change::new_attempt` and `check_failed` are package-only: only `network` starts an epoch change (for a passed proposal or a scheduled resharing). If anyone could call `new_attempt`, they could install any committee and next version, and the current committee would reshare the secrets to it.
- Nothing else checks liveness. The other session functions (`pq_vss`, `pq_dkg`, `pq_dkr`, `pq_recon`, `voting`) act only on the session passed to them, under that session's own rules (§2.1).

**Activation.** `network::activate()` (entry, anyone):

1. The core points at this version (else `0x3000a`) and it is not active yet (else `0x80010`).
2. Parse `core::handoff()` (aborts if malformed or followed by trailing bytes) and validate it: committee of 4 to 20 distinct nodes (`0x10008`, `0x10009`); `endpoints` and `epoch_keys` as long as `nodes`, and no secrets without an epoch change (`0x1000e`); duration ≥ 30 s (`0x1000b`); no duplicate keypair ids (`0x1000d`).
3. Create `State` from the handoff: the committee with its `endpoints` and `epoch_keys` as the handoff gives them, `epoch_start_time_micros = min(handoff start, now)`, empty proposal slots, `successor = @0x0`. Nothing is written anywhere else.

Until `activate` runs, `touch` cannot create a session at the version, so nothing exists at $X$ that the handoff does not describe.

### 2.5 Reading rule

Every reader reads in two steps and never caches the version across reads:

1. $X$ = `C::core::current()`.
2. `X::network::state_view_bcs()` ([`wire-formats.md`](./wire-formats.md) §4.5). If it aborts because $X$ is not activated yet (`X::network::is_active()` is false), read `C::core::handoff()` instead: it holds the epoch, committee, endpoints, epoch keys and secrets that $X$ will import unchanged.

A view that names a `successor` means the core moved between the two reads; the reader reads again. Writes go to $X$; `touch` and `new_proposal` of any other version abort `0x3000a`.

The node routes chain calls about a session to the version that created it (the resource type at the session's address, e.g. `0x<v>::pq_dkg::Session`), and key lookups for an epoch change to the version of that `epoch_change` session (`worker-components/network-node/src/pq/chain/versions.rs`). A write to a non-current version is skipped and treated as done: nothing reads that version's sessions any more.

### 2.6 Deploying a version

Anyone can deploy a version; deploying gives no power over the network.

1. Deployer $D$ calls `0x1::resource_account::create_resource_account_and_fund(seed, [], amount)`. The version address is $X$ = SHA3-256($D$ ‖ seed ‖ `0xFF`); `amount` pays $X$'s publish gas.
2. $D$ publishes the eight packages in the order of §1.4 with `aptos move publish --sender-account X --named-addresses ace=X,ace_core=C,deployer=D`.
3. Publishing `network` runs its `init_module`, which takes $X$'s signer capability and zeroes $X$'s authentication key. $D$ can no longer sign for $X$.

`X::network::deployer()` returns $D$. The CLI does all of it with `ace version deploy` ([`../operators/deployment.md`](../operators/deployment.md)).

### 2.7 Vetting a version

Before backing a switch, each node checks the target address $X$ (`ace version vet`; `ace proposal new/review/vote` run it automatically for a spec whose `version` is not the current one):

| Check | Why |
|---|---|
| $X$'s authentication key is all zeros | No key can sign for $X$ (publish more code, move its resources) |
| `0x1::code::PackageRegistry` at $X$ lists exactly the eight packages, each immutable, with the expected modules | Nothing extra, nothing upgradable |
| Every module at $X$ equals, byte for byte, the module rebuilt from local sources with `ace=X`, `ace_core=C`, `deployer=X::network::deployer()` | The code at $X$ is the reviewed source |

Vetting proves that $X$ runs specific sources; it does not review those sources. The rebuild matches only from the same sources (the release tag $X$ was built from) and the same Move compiler (aptos CLI version). Vetting cannot show that the new version's epoch change works: a version whose epoch change is broken can never hand over to a fixed one, so every version must complete a full epoch change on a test network before a committee votes it in.

### 2.8 Node behaviour across a switch

A node reads once per maintainer iteration (every 5 s, §2.5) and acts on what it reads:

| What it reads | What it does |
|---|---|
| $X$ live, no successor | Normal operation. In its rotating slot (one committee member per 5-second window of wall-clock time), submits `X::network::touch` when an epoch change runs, the epoch is over, or a proposal passed. |
| $X$ current, not activated | Uses the handoff as the state: keeps serving requests and retaining keys and shares exactly as at the end of the predecessor. If it is in the committee, submits `X::network::activate` every iteration until a read shows $X$ active (every member does, so no single node delays the switch; losing the race, `0x80010`, is ignored). |
| A version with a successor | Reads again through the core on the next iteration. |

The node needs no restart and no configuration change: `--ace-deployment-addr` is the core address. Request envelopes and shares are named by epoch-change id, not by version, and the handoff carries the current epoch change, its keys and the previous epoch change, so requests are served throughout. A node without a state store takes part only in activation and `touch`.

### 2.9 Genesis

1. The deployment operator publishes `core` at their account $C$ (`ace_core = C`).
2. Someone deploys the first version $X$ (§2.6).
3. The operator calls `C::core::initialize(X, handoff)` with the genesis handoff: epoch 0, the start time, the epoch duration, the first committee (4 to 20 nodes) with their endpoints, no epoch change, no keys, no secrets.
4. Anyone calls `X::network::activate()`.

The first secret comes from a proposal with `new_secrets`. `core::initialize` does not validate the handoff and cannot run twice; a handoff that `activate` rejects leaves the core unusable. `ace deployment new` builds and checks the handoff and runs both transactions.

---

## 3. network: committee, epoch, top-level state

`contracts/network/sources/network.move` (entry points, validation, views) and `epoch_state.move` (the `State` resource at the version's address, and the changes an epoch change applies to it).

### 3.1 State

```move
struct State has key {
    epoch: u64,
    epoch_start_time_micros: u64,
    epoch_duration_micros: u64,
    cur_nodes: vector<address>,
    endpoints: vector<Option<String>>,          // [i]: cur_nodes[i]'s user endpoint for the epoch
    epoch_keys: vector<Option<EncryptionKey>>,  // [i]: its key registered with epoch_change
    secrets: vector<Secret>,
    epoch_change: address,           // the epoch change that set up the epoch (@0x0: none)
    previous_epoch_change: address,  // epoch_change of the previous epoch (@0x0: none)
    proposals: vector<Option<ProposalState>>,  // [i]: cur_nodes[i]'s proposal in this epoch
    epoch_change_info: Option<EpochChangeInfo>,
    successor: address,              // @0x0 while this version runs the network
}
struct ProposalState { epoch_spec: EpochSpec, description: String, target_epoch: u64, voting_session: address }
struct EpochChangeInfo { triggering_proposal_idx: Option<u64>, session_addr: address, next_version: address }
```

### 3.2 Driver: `network::touch`

`touch()` (entry, anyone; nodes call it in their rotating slot):

```
if epoch_change_info is some:
    epoch_change::touch(session)              # one step; applies the overall deadline; when the
                                              # attempt ends it applies its own end (below)
else:
    voting::touch every open proposal
    if some proposal passed (first by slot):
        epoch_change::new_attempt(some(idx), spec.version, spec.nodes, spec.epoch_duration_secs·10⁶,
                                  secrets_to_retain → their Secret records, spec.new_secrets)
    elif now − epoch_start_time_micros ≥ epoch_duration_micros:
        epoch_change::new_attempt(none, @ace, cur_nodes, epoch_duration_micros, all secrets, [])   # scheduled resharing
```

| Step | Effect |
|---|---|
| `epoch_change::new_attempt` | `new_attempt(triggering_proposal_idx, next_version, nxt_nodes, duration, retained, new)`: the session reads the current committee and the epoch change its shares are under from `ace::epoch_state` and records the `EpochChangeInfo` |
| DONE (applied by the session) | `epoch += 1`; `epoch_start_time_micros = now`; duration, `cur_nodes` and `secrets` from `epoch_change::results`; proposals reset (one empty slot per new node); `previous_epoch_change = epoch_change`; `epoch_change = session`; `endpoints` = the new committee's user endpoints in `worker_config` at this moment, `epoch_keys` = their keys registered with the session; clear `epoch_change_info`; then hand over if `next_version ≠ @ace` (§2.3) |
| FAILED (applied by the session) | Stay in the epoch (committee, secrets, epoch changes unchanged); drop the triggering proposal (its proposer may propose again); clear `epoch_change_info`; emit `EpochChangeAbandoned { epoch, session_addr, triggering_proposal_idx }` |

- While `epoch_change_info` is set, new proposals abort (`0x30003`).
- After a scheduled resharing FAILS, the epoch is still overdue, so the next `touch` starts a new attempt (a new session, a new epoch-change id).
- After a handover, `touch` aborts here (`0x3000a`) and continues at the successor.

### 3.3 Proposal validation

`new_proposal(proposer, spec_bcs, description, target_epoch)`:

| Check | Abort |
|---|---|
| Version live | `0x3000a` (core elsewhere), `0x30001` (not activated) |
| Proposer is a current node | `0x50002` |
| No epoch change running | `0x30003` |
| `target_epoch == epoch` | `0x10004` |
| `description` ≤ 1024 bytes | `0x10005` |
| Proposer has no proposal in this epoch | `0x30006` |
| Spec parses (§2.2) | `0x10001` (`epoch_spec`) |
| `version ≠ @0x0` | `0x10007` |
| `nodes`: 4 to 20, distinct | `0x10008`, `0x10009` |
| 30 ≤ `epoch_duration_secs` ≤ ⌊u64::MAX / 10⁶⌋ | `0x1000b`, `0x1000f` |
| `secrets_to_retain`: distinct, each a current secret's keypair id | `0x1000d`, `0x1000c` |
| Each new secret: usage a non-empty subset of the supported mask (16), note ≤ 256 bytes | `0x10001`, `0x10003` (`secret_usage`) |

Nothing about the proposed nodes is checked beyond the committee rules. A node new to the committee registers its endpoints in `ace_core::worker_config` (a resource of its own account) and its key with the epoch change, which waits for the keys (§6.5).

### 3.4 Views

| View | Returns |
|---|---|
| `state_view_bcs()` | BCS `network_view::StateView` ([`wire-formats.md`](./wire-formats.md) §4.5): the whole state with endpoints, epoch keys, votes and the running epoch change's status. Aborts before activation (`network::E_NOT_ACTIVE`, `0x30001`); readable after a handover. |
| `is_active()` | Whether the version was activated (it may have handed over since) |
| `deployer()` | The account that created the version's resource account |

Nodes, the SDK and the CLI read only `state_view_bcs` (through the reading rule, §2.5). A node makes every network-level decision of one iteration (activation, `touch`, registration, erasure) from one such read.

### 3.5 Committee size and thresholds

Nobody chooses a threshold. Every threshold is a function of a committee size $n$ ($4 \le n \le 20$), with $f = \lfloor (n-1)/3 \rfloor$:

| Threshold | Value | Computed in | Applied to |
|---|---|---|---|
| Proposal quorum | $n - f$ of the current committee | `network::proposal_quorum` | every proposal's `voting::Session` |
| Secret threshold | $t = f + 1$ | `pq_vss::derived_threshold` | every `pq_dkg` / `pq_dkr` / `pq_vss` session |
| Key registrations | Every holder, or at the deadline $n' - f'$ of the new committee (and $n - f$ of the old one if a secret is reshared) | `epoch_change` | AWAIT_KEYS (§4.2) |
| Dealings needed | $n - f$ successful dealer sessions | `pq_vss::dealing_phase_result` | `pq_dkg`, `pq_dkr` (§6.3) |
| Worker ACKs | All $n$ ACKs before the deadline, or $n - f$ at the deadline | `pq_dkg` | DKG DONE (§6.3) |
| Reconstruction quorum | $f + 1$ equal votes | `pq_recon` | masked secret public (§6.4) |
| New-holder quorum | All $n'$ ACKs before the deadline, or $n' - f'$ at the deadline | `pq_dkr` | DKR DONE (§6.4) |
| Client decoding | $t + f$ consistent partials | client | request path (§7) |

For example $n = 4$: $f = 1$, quorum 3, $t = 2$; $n = 7$: $f = 2$, quorum 5, $t = 3$; $n = 20$: $f = 6$, quorum 14, $t = 7$. A committee change changes every threshold with it: each DKR deals from the old committee's $(n, t)$ to the new one's $(n', t')$. Why the secret threshold cannot be configured higher is in [`cryptography/pilvi-security.md`](./cryptography/pilvi-security.md) §2.

---

## 4. epoch_change

`contracts/network/sources/epoch_change.move`. One session object per attempt; its address is the attempt's **epoch-change id** (§6.5).

### 4.1 Session

```move
struct Session has key {
    caller: address,                      // the version
    cur_nodes: vector<address>,
    nxt_nodes: vector<address>,
    nxt_epoch_duration_micros: u64,
    old_epoch_change: address,            // cur_nodes store their shares of secrets_to_reshare under it
    secrets_to_reshare: vector<Secret>,
    new_secret_requests: vector<SecretRequest>,
    state_code: u8,
    dkgs: vector<address>,
    dkrs: vector<address>,
    start_micros: u64,                    // creation: start of AWAIT_KEYS and of the overall deadline
    holders: vector<address>,             // nxt_nodes, then the nodes only in cur_nodes if a secret is reshared
    regs: vector<Option<HolderInfo>>,     // regs[i]: holders[i]'s registration (§6.5); final once AWAIT_KEYS ends
    failure: u8,                          // 0 none, 1 keys, 2 sub-session failed, 3 deadline
}
```

`new_attempt(triggering_proposal_idx, next_version, nxt_nodes, duration, secrets_to_reshare, new_secret_requests)` (package-only; the current committee and the epoch change `secrets_to_reshare` are held under come from the network's current epoch, `ace::epoch_state`) aborts if either committee is outside $[4, 20]$ (`0x10004`) or a request is invalid.

### 4.2 State machine

```
   STATE__AWAIT_KEYS (4)    → initial. touch() waits until every holder (nxt_nodes, plus cur_nodes
                              if a secret is reshared) has registered its X-Wing key with this
                              attempt (register()), or until KEY_WAIT_DEADLINE (600 s) if then
                              ≥ n'−f' of nxt_nodes (and, if a secret is reshared, ≥ n−f of cur_nodes)
                              have; below that → FAILED. Once it ends, register() aborts.
   STATE__START_DKRS (0)    → touch() creates one pq_dkr::new_session per secret to reshare
                              (old_epoch_change, cur_nodes → nxt_nodes, registrations), one per call
   STATE__START_DKGS (1)    → touch() creates one pq_dkg::new_session per new secret request
                              (nxt_nodes, registrations), one per call
   STATE__AWAIT_SUBSESSION_COMPLETION (2)
                            → touch(): any sub-session failed → FAILED; all completed → DONE
   STATE__DONE (3)          → results() = (nxt_nodes, reshared secrets in order then new ones, duration)
   STATE__FAILED (5)        → terminal; results() aborts. Entered from AWAIT_KEYS (keys below threshold
                              at its deadline), from AWAIT_SUBSESSION_COMPLETION (a sub-session failed),
                              or from any non-terminal state once TRANSITION_DEADLINE (1 h) has passed
                              since creation (applied by touch() and check_failed()). Every unfinished
                              pq_dkg / pq_dkr is cancelled; event EpochChangeFailed { session_addr, reason }.
```

An attempt with no secret to reshare or create still collects the new committee's registrations in AWAIT_KEYS, then reaches DONE four touches after the last registration (one ends AWAIT_KEYS, three more).

Views: `is_session`, `completed`, `failed`, `failure_reason`, `deadlines_micros` (AWAIT_KEYS deadline, overall deadline), `must_register(session, node)`, `registered(session, node)`, `holders`, `registrations_bcs`, `awaiting_keys`.

**Deadlines.** `KEY_WAIT_DEADLINE_MICROS` = 10 min: a node registers with one transaction as soon as it sees the attempt, and the wait ends early once every holder has. `TRANSITION_DEADLINE_MICROS` = 1 h from creation, AWAIT_KEYS included. The slowest expected transition ($n = n' = 20$, a few secrets) takes about 35 minutes: the 10-minute key wait, a dealing phase of at most 20 minutes (§6.3), and a few minutes for the reconstruction vote and the new holders' ACKs (§6.4). The deadline also covers sub-sessions that stop moving without failing, for example because nobody touches them.

---

## 5. Voting

`contracts/voting/sources/voting.move`. A `t`-of-`n` vote; `network::new_proposal` opens one per proposal with $t = n - f$ of the current committee (§3.5).

```
   STATE__ACCEPTING_VOTES (0) → touch(): count(votes) ≥ threshold → STATE__PASSED (1)
                              → cancel() (owner only)              → STATE__CANCELLED (2)
```

`vote(voter, session)` (entry): a qualified voter votes once, while the session accepts votes. `ProposalView.voting_passed` in the state view is `count(votes) ≥ threshold`, so a node knows a proposal has passed before the `touch` that records it.

---

## 6. PQ threshold-PRF secrets (`pq_vss`, `pq_dkg`, `pq_dkr`, `pq_recon`)

Every secret has usage `USAGE__PILVI_DPRF_13824_Q318 = 16` (primitive 4). The session modules have no group elements, no homomorphic commitments and no public keys. Dealings are bound by SHA3-256 hash commitments and by the Π_LA linear-relation check over $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$ (`pq_rq`). Shares never touch the chain. A committee of $n$ nodes ($4 \le n \le 20$) has $f = \lfloor (n-1)/3 \rfloor$ and $t = f + 1$. Byte layouts: [`wire-formats.md`](./wire-formats.md) §5.

**Network model.** The PQ protocols assume a **synchronous** network; their safety relies on it.
- **VSS timing** (`pq_vss::ACK_WINDOW_MICROS`): an honest recipient fetches, verifies, stores and ACKs its share within the window after the dealer's commit. An honest dealer finishes its session (commit, then the reveal path for non-ACKers) within the dealing phase of `pq_dkg` / `pq_dkr` (`pq_vss::DEALING_PHASE_MICROS`, §6.3).
- **An honest node that misses the window counts toward $f$.** Its shares may be published by the reveal path (§6.1), so for privacy it is treated like a corrupted node. A node with no registration in the attempt (§6.5) is in the same position.
- **DKR timing.** Once $Q_\rho$ freezes, the old holders have five minutes to reconstruct and vote (every honest old holder must discover the session, obtain enough aggregate shares, decode and get its vote included), then every honest new holder has five minutes to fetch $x$, persist its share and get its ACK included. Old holders must serve during these intervals. The bound includes polling, contention across secrets, retries and transaction latency. Missing a window counts toward the relevant committee's fault budget. The same budget covers Byzantine members.
- **Detection is partial.** Under synchrony every honest dealer's session succeeds, so at least $n - f$ do. `pq_dkg` and `pq_dkr` FAIL an attempt with fewer (§6.3), and the epoch change rolls back and retries. That check catches some violations of the model, not all: an honest node that missed the window can be revealed while every session still succeeds.
- **The values: ACK window 5 minutes, dealing phase 20 minutes.** Both cover a node restart or an RPC outage of a few minutes; a node that is away longer during the window becomes one of the $f$. They cost time only when a node really is offline or misbehaving: when everyone ACKs, a session succeeds at once, and the dealing phase closes as soon as no session is open. The node works on all its sessions at once (below) and sends its ACKs concurrently, with no limit on transactions in flight, each waiting for its commit (about 1–2 s on mainnet). At $n = 20$ a node in both committees of a DKR sends up to 40 ACKs per secret. The rest of the window is for restarts and outages. The dealing-phase budget is in §6.3.
- **Epoch clients.** The maintainer reads the network every 5 s. It uses one ledger snapshot for membership, promotion and retention. An epoch is a number in `epoch_state::State`. A separate `epoch_change` session identifies each attempt, so a retry can replace the candidate without advancing the number. A worker with a state store runs one [epoch client](../../worker-components/network-node/src/pq/epoch_cli.rs) for each epoch it still has a part in, and each client is a loop over what the latest snapshot shows about its epoch, one phase per view: (1) set up, as a node of the next committee: run the epoch change that creates the epoch as an incoming member; (2) serve: the epoch is current and its keys and shares in the state store answer requests; nothing runs; (3) hand over, as a node of the current committee: run that epoch change as an outgoing member (if it fails and is replaced, the next view names the replacement); (4) grace: the epoch is over, its keys and shares stay served for 30 s for clients that read an older network state; nothing runs, and the maintainer erases the material when the window has passed. Every iteration the maintainer asks for the clients the snapshot calls for (the current epoch's, the next one's while an epoch change runs, the previous one's during its grace); a client that is not asked for within a TTL (30 s) is told to shut down and winds down. The same holds one level down: **a parent protocol never decides that a child is no longer wanted.** Each iteration it reads the current state and renews the children that state calls for (`Children::ensure`); a child not renewed within the TTL gets a shutdown signal on its own `shutdown_rx`, handles it in its event loop and ends, and so does a child whose parent is gone. Items a protocol serves to peers work the same way: the pull server serves an item for a TTL after it was registered or last renewed, so an owner that stops asking stops serving. All protocols resume from the chain and the state store, so a child that lapses by mistake only costs a restart. The epoch-change protocol (`network-node pq-epoch-change`) registers the node's key if the node is a holder of the attempt, renews, per sub-session, a DKG, or a DKR old holder (outgoing) or new holder (incoming), and ends when the attempt is over. A VSS holder pulls its dealing through the dealer's peer endpoint even when it is the dealer itself.
- **Protocol clients.** Each epoch can receive its own shares and start handing them to its successor at the same time. Its [epoch-change client](../../worker-components/network-node/src/pq/protocols/epoch_change.rs) discovers the DKG and DKR sessions as they appear on chain. The incoming committee starts one DKG worker (`pq-dkg`) per new secret and one DKR new holder (`pq-dkr-dst`) per retained secret. The outgoing committee starts the corresponding DKR old holders (`pq-dkr-src`), which start the reconstruction (`pq-recon`) once $Q_\rho$ is frozen. Each DKG worker or DKR old holder starts a dealer (`pq-vss-dealer`) for its own VSS session, whether or not the node has a key in the attempt. A node with a key also starts a recipient (`pq-vss-recipient`) for each VSS session; a recipient handles every position the node's account holds in the session. Every protocol has a flat configuration and a `run`, and is also a `network-node` command; a protocol that contains others starts them by building their configuration and calling their `run`. The protocols of one process share its chain connection, state store and peer data server, which the first of them opens (`pq::chain::init_or_get`, `state_store::init_or_get`, `maintainer_data_server::serve`).
- **Concurrency.** Each client polls its own session and retries every 2 s. A parent renews the children the current state calls for every iteration; a child that failed is started again, and one not renewed within the TTL shuts itself down. A worker that has not derived its DKG share or its new DKR share by the time the session ends (DONE or FAIL) gets none from it: the next resharing gives it one. Transactions use a per-process nonce. On the reveal path a dealer uploads $z$ chunk by chunk, then reveals the openings in parallel, each chunk by chunk in order.

### 6.1 `pq_vss` single-dealer session

`contracts/pq-vss/sources/pq_vss.move`. One dealer shares a vector of 54 $R_q$ polynomials of degree $\le t-1$ (plus the Π_LA mask polynomial $r$) to $n$ recipients. Recipient $k$ gets its opening (55 $R_q$ elements and a 32-byte salt) point-to-point, encrypted with X-Wing to its pinned epoch key, together with the public Π_LA polynomial $z$: it **pulls** the ciphertext from the dealer once the commitment is on chain (§6.6).

**$z$ by hash.** The chain stores only `z_hash` = H($z$), never $z$ itself, in the normal path. Each recipient checks the $z$ it received against `z_hash`, and the opening against $c_k$ and $z(\beta_k)$, before it ACKs. A recipient that did not get a matching $z$ does not ACK. $z$ goes on chain only on the reveal path, uploaded once per session. This is enough because Π_LA needs every recipient to check against the same $z$, not $z$ on chain: all honest recipients compare with the same `z_hash`, so they use the same $z$. The Fiat–Shamir challenge is computed from the commitments alone. In the normal path this keeps $z$ ($t$ elements of $R_q$, or $t + t' - 1$ in a dual session, about 10 KB each) off chain.

```
STATE__DEALER_COMMIT (0)
   │ on_dealer_commit(commitments c_0..c_{n-1}, ct_digests, z_hash)   one transaction;
   │   fixes the Π_LA challenge (from the commitments only), starts the ACK window
   ▼
STATE__RECIPIENT_ACK (2)
   │ on_share_holder_ack ...   all ACKed ──────────────────────────────▶ STATE__SUCCESS (4)
   │ on_dealer_upload_z (first call): needs ACK_WINDOW elapsed and ≤ f non-ACKers
   ▼
STATE__DEALER_REVEAL (3)
   │ on_dealer_upload_z chunks (≤ 5 elements per call, in order, once per session)
   │   last chunk: H(uploaded z) ≠ z_hash ─────────────────────────────▶ STATE__FAILED (5)
   │ on_dealer_reveal chunks (≤ 5 elements per call, in order; only after all of z)
   │   last chunk of an opening: check c_p and the R_q relation
   │     either check fails ───────────────────────────────────────────▶ STATE__FAILED (5)
   │   every non-ACKer verified ───────────────────────────────────────▶ STATE__SUCCESS (4)

any non-terminal state ── cancel (creator only) ───────────────────────▶ STATE__CANCELLED (6)
```

State code 1 is unused.

**Stuck dealers need no per-session deadline.** A dealer that never commits, or never finishes uploading $z$ or its reveals, leaves its session open. `pq_vss` does not move it to FAILED by itself. The deadline lives one level up: `pq_dkg` and `pq_dkr` close their dealing phase at the latest `DEALING_PHASE_MICROS` after it started, leave such a session out of $Q$ / $Q_\rho$ and cancel it (§6.3).

- **Reveal cap.** The reveal phase (the first `on_dealer_upload_z`) may start only if at most $f$ recipients did not ACK. Every non-ACKer must then be revealed, so at most $f$ openings ever become public. Non-ACKers count toward the cap whether or not they are faulty.
- **Relation check.** On the last chunk of opening $p$, the chain recomputes $c_p$ from the revealed elements and salt, and checks $e_{54} + \sum_{m<54} d_m e_m = z(\beta_p)$ in $R_q$, using the uploaded $z$ that already matched `z_hash`. Here $\beta_p = X^{16p}$, so evaluation is signed rotations plus scalar multiply-accumulate; there is no ring multiplication.
- **Cancellation.** `cancel(caller, session)` succeeds only for the object owner, i.e. the `caller` passed at creation. On a non-terminal session it sets `STATE__CANCELLED`, after which every dealer and recipient entry point aborts with `E_WRONG_STATE`. On a terminal session it is a no-op. `pq_dkg` and `pq_dkr` cancel the sessions still open when their dealing phase closes (§6.3, §6.4). `pq_dkg::cancel` / `pq_dkr::cancel` (called by `epoch_change` on FAILED) cancel every open VSS session of theirs. A `pq_recon` session cannot be cancelled; it fails at its deadline.
- **Holder info.** A session carries, per position, what everyone needs to talk to that holder (`holder_infos: vector<Option<HolderInfo>>`, fixed at creation): `some(HolderInfo { pk })` is the X-Wing key the dealer encrypts the position's ciphertext to, `none` means the position has no key. Where a holder serves peer pulls is its endpoint, a long-term resource of its account (`ace_core::worker_config`, §6.5), read when needed. The session refers to nothing else on chain, so it can be created by anyone with these inputs (`new_session_entry`, `new_dual_session_entry`) and verified on its own. `pq_dkg` and `pq_dkr` take the infos from `epoch_change`, which passes the registrations it collected once AWAIT_KEYS is over (§6.5). Every session of the attempt carries the same infos, and nothing can be registered after AWAIT_KEYS. A position with no key gets no ciphertext (its `ct_digest` is ignored), cannot ACK (`E_NO_KEY`), and is served by the reveal path, so it counts toward the reveal cap $f$ (per segment). A node without an info still deals: its own position, like any position with no key, is revealed on the reveal path and counts toward the cap.

### 6.2 `pq_vss` dual (two-segment) session

`pq_vss::new_dual_session(caller, dealer, old_holders, new_holders, holder_infos)`, used only by `pq_dkr`. The dealer shares one fresh mask $\rho$ to two committees at once:

- toward the $n$ old holders with polynomials $a^{(m)}$ of degree $\le t-1$, and
- toward the $n'$ new holders with polynomials $b^{(m)}$ of degree $\le t'-1$,
- with $a^{(m)}(0) = b^{(m)}(0)$. Here $t$ and $t'$ are derived from $n$ and $n'$ separately.

Together the two sharings form one codeword of a linear code of dimension $t + t' - 1$, and Π_LA runs over that code without change. The differences from single mode are:

| Aspect | Dual session |
|---|---|
| Positions | Global: old holder $i$ is position $p = i$, new holder $k$ is $p = n + k$. `share_holders` = `old_holders ++ new_holders`; every per-position vector has $n + n'$ entries, old segment first. |
| Overlap | An address may appear once in each segment (a node in both committees holds two positions). Duplicates inside one segment are rejected. |
| Evaluation points | Restart per segment: position $i$ uses $\beta_i$, position $n + k$ uses $\beta_k$. |
| Threshold fields | `Session.threshold` = $t$, `old_size` = $n$, `new_threshold` = $t'$ (a single session has `old_size = new_threshold = 0`). Views `is_dual`, `dual_layout` → $(n, t, n', t')$. |
| Challenge | Own domain `ACE-PQVSS-v1/dual-challenge`, binding $n, n', t, t'$ and all $n + n'$ commitments. |
| $z$ | Off chain, committed by `z_hash` and uploaded only on the reveal path, as in single mode. $t + t' - 1$ elements laid out $[z_0, z^a_1..z^a_{t-1}, z^b_1..z^b_{t'-1}]$. Position $i$ is checked against $(z_0, z^a_1, ..)(\beta_i)$, position $n + k$ against $(z_0, z^b_1, ..)(\beta_k)$. The shared $z_0$ is what enforces $a(0) = b(0)$. |
| ACK | `on_share_holder_ack_at(recipient, session, position)`. The address-based `on_share_holder_ack` aborts (`E_POSITION_REQUIRED`) because an address may hold two positions. |
| Reveal cap | Per segment: the reveal phase needs at most $f$ non-ACKers among old positions **and** at most $f'$ among new positions. |
| Success | Every position of both segments ACKed or verified. |

The state codes, the $z$-by-hash commit and the reveal path are the same as in §6.1. A single session's commitment and challenge formats and its checks do not depend on the dual mode.

### 6.3 `pq_dkg`

`contracts/pq-dkg/sources/pq_dkg.move`. Every worker deals one single-mode `pq_vss` session toward all workers; worker $k$'s share is $s_k = \sum_{j \in Q} f_j(\beta_k)$, computed off chain. No public key is produced. `new_session(caller, workers, expected_usage, note, epoch_change, worker_infos)` records the attempt's epoch-change id (`Session.epoch_change`) and the holder infos the caller passes (`Session.worker_infos`, one per worker, else `E_INVALID_HOLDER_INFOS`); every VSS session carries exactly those (§6.1). The worker stores $s_k$ as `shares/<DKG session>/my-result`, tagged with the attempt's epoch change. Each dealer samples a random 32-byte dealing seed and persists it before it commits (§6.5). The secret's keypair id is the `pq_dkg` session address.

States: START_VSSS (0) → VSS_IN_PROGRESS (1) → AWAIT_WORKER_ACKS (4) → DONE (2) or FAIL (3). `touch` (public) and `touch_entry` (entry) advance it. Closing the dealing phase freezes $Q$ and moves to AWAIT_WORKER_ACKS; see below.

**Dealing phase: wait for a deadline, then take every success.** There is no race to finalize. The touch that moves the session to VSS_IN_PROGRESS (all $n$ VSS sessions created) records `vss_start_micros`. The phase ends at the latest at `vss_start_micros + DEALING_PHASE_MICROS` (`pq_vss::dealing_phase_micros()`). `touch` applies `pq_vss::dealing_phase_result`, the rule `pq_dkr` uses too (§6.4), with $f = \lfloor (n-1)/3 \rfloor$:

| Condition at a `touch` | Outcome |
|---|---|
| No session is open (each SUCCESS, FAILED or CANCELLED) and at least $n - f$ succeeded | $Q$ frozen early: $Q$ = every successful session |
| The deadline passed and at least $n - f$ succeeded | $Q$ frozen: $Q$ = every successful session; every session still open is cancelled |
| The deadline passed with fewer than $n - f$ successes | FAIL |
| Fewer than $n - f$ sessions can still succeed (the others FAILED or were cancelled) | FAIL at once |
| Otherwise | keep waiting |

Every session still open is cancelled whenever the phase closes. The creator's `cancel` (`epoch_change` on FAILED) also moves the DKG to FAIL. Nodes `touch` again once the deadline has passed, whatever their rotating slot, since the chain closes the phase only on a `touch`.

**Share ACKs.** Once $Q$ is frozen, every worker sums the shares of the sessions in $Q$ (`qualified`), persists its share, then calls `on_worker_ack` (once, strictly before `ack_deadline_micros`, five minutes after $Q$ froze). The DKG is DONE once all $n$ workers ACKed; at the deadline `touch` decides with the ACKs before it: at least $n - f$ → DONE, otherwise FAIL. So DONE means at least $n - f$ workers hold their share, which the PRF's liveness needs; a worker that has not finished by then gets no share from this DKG and counts toward $f$ (the next resharing gives it one).

*Rationale.* Under synchrony every honest dealer succeeds: at most $f$ recipients are faulty, and the dealer can always reveal them (the reveal cap is $f$). So at least $n - f$ sessions succeed, and fewer means the model was violated in this attempt: the DKG FAILS, and the epoch change rolls back and retries. Privacy needs only $t = f + 1$ dealings in $Q$ (one honest dealer), which $n - f \ge 2f + 1$ implies. The check does not catch every violation (see the network model above).

*Deadline.* 20 minutes covers an honest dealer's worst case with margin: its commit delayed by its own restart (up to about 5 minutes), the 5-minute ACK window, the node's 20 s reveal grace, then $z$ (at most 3 transactions, in order) and up to $f$ reveals per segment of 11 transactions each (each in order, the reveals in parallel). A dual session at $n = n' = 20$ has up to 135 such transactions. The node sends no more than one transaction per opening at a time and has no limit on transactions in flight, so the reveal path takes about $3 + 11 = 14$ rounds of commits, under a minute at 1–2 s per commit, also when it reveals in several sessions at once. That is about 11 minutes in all for one session; the rest is margin. A whole transition then takes at worst about 35 minutes, inside the 1-hour overall deadline (§4.2).

### 6.4 `pq_dkr` and `pq_recon`: mask-and-open resharing

`contracts/pq-dkr/sources/pq_dkr.move`, `contracts/pq-recon/sources/pq_recon.move`. Mask-and-open resharing (`worker-components/pilvi/SPEC.md` §10, "Option C"). No old holder reshares its own share, so no constant term has to be proven equal to a share, which hash commitments could not do. Instead, the old committee deals a fresh uniform mask $\rho$ to both committees, as $A$ toward the old committee and $B$ toward the new one, with $A(0) = B(0) = \rho$. The old holders reconstruct the masked secret $x = r + \rho$ among themselves (`pq_recon`) and publish it. Each new holder then subtracts its share of the mask: $s'_k = x - B(\beta'_k)$.

```move
struct Session {                            // pq_dkr
    caller: address,
    original_session: address,              // the secret's pq_dkg session = keypair id
    previous_session: address,              // the pq_dkg / pq_dkr session whose output current_nodes hold
    old_epoch_change: address,              // the epoch change current_nodes store their shares under
    expected_usage: u64, note: String,
    current_nodes: vector<address>, current_threshold: u64,   // old committee (n, t), derived
    new_nodes: vector<address>,     new_threshold: u64,       // new committee (n', t'), derived
    state_code: u8,
    vss_sessions: vector<address>,          // [j] = dual pq_vss dealt by current_nodes[j]
    q_rho: vector<u64>,                     // every successful dual session (indices into vss_sessions),
                                            //   ascending; empty until frozen, then >= n - f entries
    recon_session: address,                 // the old holders' pq_recon; @0x0 until Q_rho is frozen
    new_holder_acks: vector<bool>,          // [k] = new_nodes[k] ACKed; empty until x is public
    epoch_change: address,                  // the attempt's epoch-change id (§6.5)
    old_infos: vector<Option<HolderInfo>>,  // key of current_nodes[i] (none: no key)
    new_infos: vector<Option<HolderInfo>>,  // the same for new_nodes
    vss_start_micros: u64,                  // start of the dealing phase (§6.3); 0 before
    ack_deadline_micros: u64,               // exclusive deadline for new-holder ACKs; 0 until x is public
}

struct Session {                            // pq_recon
    caller: address,
    holders: vector<address>,               // n holders, threshold t = f + 1
    sources: vector<address>,               // the sharings whose shares each holder sums
    infos: vector<Option<HolderInfo>>,      // key of holders[i]
    votes: vector<vector<u8>>,              // [i] = hash holders[i] voted for (empty = not yet)
    state_code: u8,                         // ACTIVE (0), DONE (1), FAIL (2)
    result_hash: vector<u8>,                // empty until DONE
    deadline_micros: u64,                   // exclusive deadline for votes
}
```

`new_session(caller, secret, old_epoch_change, current_nodes, new_nodes, epoch_change, old_infos, new_infos)` takes the holder infos of both committees from the caller (one per node, else `E_INVALID_HOLDER_INFOS`) and `original_session` and `previous_session` from the `Secret` (its `keypair_id` and `session`). `touch` then creates the $n$ dual sessions, one per call (one transaction cannot create them all: at $n = n' = 10$ that already costs 1.3M gas units, and at 20 it exceeds the execution limit). At DONE, `secret_of` returns `Secret { keypair_id: original_session, session: <this session>, expected_usage, note }`.

```
   ┌──────────────────────────────┐
   │ DUAL_GEN_MASK (1)            │ ← new_session(...)
   └──────┬───────────────────────┘
          │ touch(), one call per old node j:
          │   pq_vss::new_dual_session(dealer = current_nodes[j],
          │       old = current_nodes, new = new_nodes, old_infos ++ new_infos)
          │   last touch: vss_start_micros := now; the dealing phase runs, at most
          │   DEALING_PHASE_MICROS (§6.3)
          │ touch(), pq_vss::dealing_phase_result over the n dual sessions:
          │   ≥ n − f succeeded and (none open, or the deadline passed):
          │     q_rho := every successful session, ascending
          │     pq_vss::cancel every session still open (no-op on finished ones)
          │     recon_session := pq_recon::new_session(current_nodes,
          │         sources = [previous_session] ++ q_rho sessions, old_infos)
          │     emit MaskDealersFrozen { q_rho, recon_session }
          │   < n − f can still succeed, or deadline passed with < n − f → FAIL (open ones cancelled)
          │ cancel() (creator, i.e. epoch_change on FAILED) → FAIL, open sessions cancelled
          ▼
   ┌──────────────────────────────┐
   │ PUBLISH_MASKED_SECRET (4)    │  the old holders reconstruct x = r + ρ (pq_recon)
   └──────┬───────────────────────┘
          │ touch(): pq_recon::touch; recon FAILED → FAIL;
          │   recon DONE (f + 1 equal votes) → ack_deadline_micros := now + 300,000,000
          ▼
   ┌──────────────────────────────┐
   │ AWAIT_NEW_HOLDER_ACKS (5)    │  x is public: new holders derive and persist s'_k
   └──────┬───────────────────────┘
          │ on_new_holder_ack(new_holder): once per new holder, strictly before the deadline;
          │   all n' ACKed → DONE
          │ touch() at or after the deadline, counting only earlier ACKs:
          │   ≥ n' − f' → DONE, otherwise → FAIL
          ▼
   ┌──────────────────────────┐        ┌──────────────────────────┐
   │ DONE (2)                 │        │ FAIL (3)                 │
   └──────────────────────────┘        └──────────────────────────┘
```

DONE (2) and FAIL (3) have the same codes as in `pq_dkg`. `result()` returns `(vss_sessions, q_rho, recon_session)`. `q_rho()` and `recon_session()` are views readable as soon as $Q_\rho$ is frozen. There is no Lagrange set and no chain randomness.

**Reconstruction (`pq_recon`).** The $n$ holders hold shares, at the same evaluation points, of every sharing listed in `sources`: the output of a `pq_dkg` / `pq_dkr` session, or the old-segment shares of a dual `pq_vss` session. Each holder adds up its shares into one aggregate share, pulls the aggregate shares of the others (§6.6), error-corrects them (any $t + f$ of the $n$ suffice) into the value the sum shares, and votes with `vote(hash)` for the hash of that value. The first hash with $f + 1$ equal votes ends the session (DONE, `result_hash`): at least one voter is honest, and every honest voter reconstructs the same value. The chain only counts votes; the value is not on chain. A holder that voted keeps the value and serves it to whoever asks; the asker checks it against `result_hash`. Votes must be posted strictly before `deadline_micros` (5 minutes after creation), and `touch` fails an unfinished session after it.

**Node behavior.**

1. *Old holder $j$, as dealer* (`pq-vss-dealer`). Deal the dual session `vss_sessions[j]`: sample $a_j$, $b_j$ with $a_j(0) = b_j(0) = \rho_j$ uniform, all from a dealing seed the dealer samples and persists before it commits. An old holder that does not hold $s_j$ does not deal. Commit (commitments, ct digests and `z_hash`), serve every position its opening plus $z$ when it is pulled (§6.6), and on complaint upload $z$ and reveal, as in §6.2. The dealer's seed is kept under the **old** epoch change's tag (§6.5), so $a_j$, $b_j$ become unrecoverable together with the old shares, which is the latest they may.
2. *Every holder, as VSS holder* (`pq-vss-recipient`). For each dual session, pull each position's ciphertext from the dealer (§6.6), check $z$ against `z_hash`, verify the opening for each position you hold, persist it, and ACK each position with `on_share_holder_ack_at`. A position with no key receives nothing and uses the public reveal.
3. *Old holder $i$* (`pq-dkr-src`). While DUAL_GEN_MASK, run 1 and 2. From PUBLISH_MASKED_SECRET on, take part in `recon_session` (`pq-recon`): the sources are $s_i$ and the shares $a_j(\beta_i)$ of $Q_\rho$, so the aggregate is $y_i = s_i + \rho_i$ with $\rho_i = \sum_{j \in Q_\rho} a_j(\beta_i)$. **Withholding rule: holder $i$ serves $y_i$ only if position $i$ ACKed more than $f$ of the listed VSS sessions** (`share_holder_acks[i]` in the old segment); otherwise it withholds $y_i$ and counts as one of the tolerated faults. Reason: at most $f$ dealers are faulty, so among $f + 1$ ACKed sessions at least one has an honest dealer $j$. $j$ never reveals an ACKed position (`pq_vss` rejects that), so $a_j(\beta_i)$ is known only to $j$ and $i$, $\rho_i$ has a uniform term the adversary does not know, and $y_i$ hides $s_i$. A rule that looks only at reveals is not enough: a faulty dealer can keep its own share away from an honest holder and reveal it (§6.1); with a rule "withhold if revealed in any $Q_\rho$ session", one such dealer in $Q_\rho$ with $|Q_\rho| = t$ could push honest aggregates below $t + f$ and stall every retry. Under synchrony an honest old holder ACKs every honest dealer's session, and $Q_\rho$ holds at least $n - 2f \ge f + 1$ of them, so honest old holders always serve. Aggregates are signed with the sender's account key and not encrypted ([`wire-formats.md`](./wire-formats.md) §5.8): once $x$ is public, so is $\Delta = S + A$ up to what the aggregates reveal. The old holder keeps its $a_j(\beta_i)$ under the old epoch change's tag (§6.5), so they are erased together with $s_i$. **Erase $\rho_i$ together with $s_i$.**
4. *New holder $k$* (`pq-dkr-dst`). While DUAL_GEN_MASK, run 2. In AWAIT_NEW_HOLDER_ACKS, fetch $x$ from the old holders (§6.6) and check it against `result_hash`. The hash is $d$ = SHA3-256(`ACE-PQPRF-v1/DKR-X` ‖ recon session as 32 raw bytes ‖ module-element body of $x$); the body is 551,232 bytes of NTT-domain values with no header and no length prefixes. **`worker-components/pilvi/SPEC.md` §10.5 (`pilvi::opening_digest`) is normative.** Then set $s'_k = x - \sum_{j \in Q_\rho} b_j(\beta'_k)$, persist $s'_k$ (`shares/<DKR session>/my-result`; the $b_j(\beta'_k)$ and $x$ carry the DKR's epoch change tag), and call `on_new_holder_ack`. A new holder with no key in the attempt's key set receives nothing and sits this DKR out (it gets a share at the next one).
5. *Anyone.* Call `touch` to close the dealing phase, to move on once the reconstruction is DONE or FAILED, and at the ACK deadline. A quorum alone cannot close the ACK window early because the old holders stop serving $x$ when the session ends, and a slow honest new holder would be left without a share. Only unanimity ends it early. Old and new holders poll and call it in their rotating slot. Every old holder also calls it while the dual sessions are being created (each touch creates one) and once the dealing phase or the ACK window has passed; every new holder also calls it once the ACK window has passed.

**After closing.** The old holders keep serving $x$ until the DKR is DONE or FAILED. A member that missed its share can receive a new one in a subsequent DKR if the old committee still has enough participating holders. Old share retention for requests is independent of this cutoff.

**What DONE certifies.** At least $n' - f'$ new holders (all of them, unless the deadline decided) ACKed after deriving their share from the one $x$ whose hash $f + 1$ old holders voted for. At most $f'$ can be faulty, so at least $n' - 2f' \ge t'$ honest new holders hold mutually consistent shares on $S' = x - B$, with $B = \sum_{j \in Q_\rho} b_j$, whose constant term is $x - \rho = r$. $Q_\rho$ has at least $n - f \ge 2f + 1$ dealers, so it contains at least $f + 1$ honest ones. With $n' \ge 3f' + 1$, the honest new holders alone can reach the $n' - f'$ quorum under the timing assumption above. An ACK alone does not prove possession of a share.

**What the chain does not check.** The chain never sees $y_i$, $x$ or any share. Wrong or missing $y_i$ are absorbed by error correction: liveness needs at least $t + f$ old holders that serve a correct $y_i$. Under synchrony all $n - f \ge t + f$ honest old holders do (step 3), however the faulty dealers and holders behave; a faulty dealer can make the phase run to its deadline, but not stall the DKR.

**Open proof obligations.** Mask-and-open rests on these arguments, which are not yet written up as proofs (status table, a sketch for jointly generated keys, and concerns about the source paper: [`cryptography/pilvi-security.md`](./cryptography/pilvi-security.md) §3–§5):
- **Π_LA over the dual code.** Π_LA is published for Shamir (and packed Shamir) sharings. Running it over the joint code of the two sharings is a routine generalization, but it must be written down. The proof must show that if the honest recipients' values do not come from one codeword, a random challenge lets $z$ pass with probability at most about $2^{-256}$ per NTT slot, with 256-bit (not full $\mathbb{Z}_q$) challenge scalars. It needs at least $t$ honest old and $t'$ honest new positions. DKR correctness rests on this step.
- **Privacy of the public $\Delta = S + A$.** The adversary can learn the whole polynomial $\Delta$, not just $t - 1$ points of it. Its constant term $x = r + \rho$ is independent of $r$ because $\rho$ is uniform and unknown. A simulation proof must show that the whole of $\Delta$ reveals nothing about $r$, including under mobile corruption across the two epochs, given that $\rho_i$ is erased together with $s_i$.
- **Reveal cap.** The rule that at most $f$ openings per committee become public is safe only because every non-ACKer counts toward the cap, faulty or not (§6.1). The proofs must state this assumption.
- **Withholding rule and synchrony.** The privacy of $y_i$ rests on step 3: $i$ ACKed at least $f + 1$ sessions of $Q_\rho$, so at least one honest dealer's $a_j(\beta_i)$ stays hidden. Liveness rests on the network model at the top of §6: honest old holders ACK every honest dealer's session within the window and the dealing phase is long enough for every honest dealer to finish, so $Q_\rho$ holds every honest dealer. An honest node that misses the window is counted toward $f$. The proofs must state this model; the $n - f$ check of §6.3 detects only some violations of it.

Two further questions apply to PQ secrets in general and are also open. Pilvi's security proof assumes a trusted dealer, so a key generated by `pq_dkg` needs its own argument. And there is no known result on security when one root key has two sharings across epochs with rounded partials published under both.

**Adaptive corruption.**
- *Within one committee and epoch: covered by the parameters.* A reduction can guess the corrupted set up front; it is right with probability $1/\binom{n}{f}$, so an adaptive adversary's advantage is at most $\binom{n}{f}$ times the static one. Only the LWE step pays this factor: the statistical term (the rounding swap of Pilvi Thm 6) bounds a bad event that does not depend on who is corrupted, so $q$, $p$ and the noise are unchanged. The module rank is sized for it: the static lattice target is $128 + \log_2 \binom{20}{6} \approx 143.2$ bits (worst case over $n \le 20$, $f = \lfloor (n-1)/3 \rfloor$), met by rank 53 (145.6 bits); rank 54 (148.5 bits) adds one rank of margin (pilvi SPEC.md §1). This is an argument, not yet a written proof.
- *Open: the DKR window.* While a resharing runs, two committees hold shares of the same $r$. Naive guessing over both corrupted sets would cost $\binom{n}{f}\binom{n'}{f'}$, about 30 bits at $n = n' = 20$, which the parameters do not absorb.
- *Open: across epochs.* Adaptive (mobile) corruption across epochs needs its own argument, together with the privacy of $\Delta$ above.

### 6.5 Per-epoch registrations, AWAIT_KEYS, epoch-change ids and FAILED

**Each node registers exactly once with each epoch-change attempt it takes part in** (`epoch_change::register`): one X-Wing key, kept in the attempt's session (`Session.regs`, aligned with its `holders`). The key receives the transition's dealings and, if the attempt reaches DONE, it is the node's request-envelope key for the whole epoch. A node's **endpoints** are not part of it. They are a long-term resource under the node's own account, kept in the core so that they do not depend on the version: `ace_core::worker_config::register_endpoints(user, peer)` sets the **user endpoint**, where clients send requests, and the **peer endpoint**, where the other nodes pull what the protocols serve (§6.6). A node with a state store registers them at startup whenever they differ from what is on chain (`ensure_endpoints`, `worker-components/network-node/src/pq/chain/aptos.rs`), and they may change at any time. The state view's `NodeView.endpoint` is a copy of the user endpoint taken when the epoch is set up; peers read the peer endpoint when they pull.

- **Epoch-change id.** Every epoch-change attempt is an `epoch_change` session object, and the address of that object is the attempt's epoch-change id. Registrations, shares, seeds and requests name the attempt by this address. A retry after a FAILED attempt is a new session, so it has a new id and collects new registrations; the id is not the epoch number. `@0x0` means "none" (no object has that address).
- **AWAIT_KEYS** (first state of every transition, §4.2). The holders are `epoch_change::holders` (view `must_register(session, node)`): `nxt_nodes`, plus `cur_nodes` if a secret is reshared (a DKG-only transition needs no old-committee registrations). When a holder sees the attempt (the state view's `epoch_change_info`, with `failed` not set), its epoch-change protocol (`pq-epoch-change`, which the maintainer starts) persists a 32-byte `epoch_seed` in its state store (a fresh random one, unless a seed persisted before a crash is waiting) and calls `register(session, bcs(HolderInfo { pk: keygen_from_seed(KDF(epoch_seed, "xwing-epoch-dk")) }))` (store before chain, so a crash in between re-registers the same seed). `register` accepts a holder (`0x50003`) once (`0x10005`), only while the attempt is in AWAIT_KEYS (`0x30002`), X-Wing keys only (`0x10007`). The epoch change proceeds once every holder has registered, or at the 600 s deadline once at least $n' - f'$ of the new committee (and, if a secret is reshared, $n - f$ of the old) have. Below that at the deadline the attempt FAILS.
- **What the sub-sessions carry.** Once AWAIT_KEYS is over the registrations are final (`register` aborts). Every sub-session of the attempt is created with them (§6.1): a holder's info is its registration, `none` if it did not register (no ciphertext, its share is revealed, counting toward $f$). Success still needs every position ACKed or revealed. Dealers and holders read keys from the session itself and peer endpoints from the workers' accounts. A node checks its own registration with `registrations_bcs(session)` ([`wire-formats.md`](./wire-formats.md) §5.7); clients use `NodeView` (below).
- **After DONE.** The attempt applies its result (`epoch_state::finish_epoch_change`): it becomes `State.epoch_change`, the old one `previous_epoch_change` (§3.2), and the new committee's user endpoints (from `worker_config`) and registered keys are copied into the epoch (`State.endpoints`, `State.epoch_keys`). The state view lists each node's endpoint and key for `epoch_change` (`NodeView`); clients use those, not anything newer, which may already belong to the next transition. The request path reads this key's seed, and the shares the epoch's index entry lists (`shares/<producing session>/my-result`), from the state store ([`wire-formats.md`](./wire-formats.md) §5.9). The transition out of the epoch does not use this key: every node registers its next key first.
- **Across a version switch.** The handoff carries `epoch_change`, `previous_epoch_change` and every committee node's endpoint and key for `epoch_change`; `activate` takes them as the new version's `State` (§2.4). Shares stay under the same epoch-change ids, so nothing changes for the node.
- **FAILED** (§4.2). `network` stays in the old epoch (old committee, old shares, old secrets; new secrets of the attempt are not created), records nothing, drops the triggering proposal, and allows a new attempt (a new session, so a new epoch-change id). The `touch` that moves the attempt to FAILED also rolls the network back (`epoch_state::roll_back`), so from that transaction on the state view does not show the attempt.
- **Where material is kept, and who erases it.** Material is addressed by the role that keeps it and the session it is about, `<role>/<session>/<item>` (`vss-dealers`, `vss-holders`, `dvss-dealers`, `dvss-1st-holders`, `dvss-2nd-holders`, `recon-players`, `shares`; [`../operators/state-store.md`](../operators/state-store.md)): a protocol reads another's output by session address, and the output share of a DKG or DKR is `shares/<producing session>/my-result`. No key names an epoch. Whoever starts a protocol passes it a **tag** (an opaque string; the maintainer uses the hex of an epoch change), which the protocol writes as the item `tag` of each directory it writes, before the first item. A protocol started by a parent passes the tags on. The tag is chosen by when the material must die: what the first segment of a dual VSS session holds (and what its dealer's seed derives: $a_j$, $b_j$) carries the **old** epoch change's tag, because it is derived from the old share and must be erased together with it; everything else carries the epoch change the session runs in. **No protocol erases anything.** The maintainer erases a directory when its tag is an epoch change it no longer needs. A dealer's dealing seed is 32 random bytes it persists under the VSS session before it commits (`vss-dealers/<S>/dealing-seed` or `dvss-dealers/<S>/dealing-seed`; §6.4 step 1). For each epoch change it holds material of, the maintainer decides locally from one state view (`retention::needed`, `worker-components/network-node/src/pq/retention.rs`), then erases every directory tagged with it and, last, its seed and ledger version:
  - `epoch_change` (current): kept.
  - the running epoch change: kept unless `failed`.
  - `previous_epoch_change`: kept for a 30-second buffer window after the node first sees the (current, previous) pair, then erased. A node that restarts in the window starts the window again.
  - anything else, i.e. not shown (a FAILED attempt after the rollback, an epoch change older than previous): erased.

  **Stale snapshots.** An epoch change's life is one-way: running → FAILED (final), or running → DONE → current → previous → not shown. A snapshot therefore decides correctly about an epoch change if it is not older than the snapshot in which the node first saw it. Reads may be served by different fullnodes, so a later read can return an older snapshot. Each view response carries its ledger version (`X-Aptos-Ledger-Version`), and the node uses it twice:
  - Before it stores anything for an epoch change (the running attempt it takes part in, or the current one it holds a share of), it persists the ledger version of the snapshot that showed it, in the state store next to that material (`v1/ec/<ec>/ledger-version`, written once). It erases the epoch change only on a snapshot whose ledger version is at least the stored one; an older snapshot keeps it, and so does a failed read of the stored version. This holds across restarts.
  - It never acts on a snapshot older than the newest one it has already used: it skips it and logs. This guard is per process.
  - A response without a usable ledger version cannot be ordered: the node uses the snapshot, but erases nothing on it and records no version from it.

  Material stored without a ledger version is decided by any snapshot the second check lets through; the version is stored on the first snapshot that shows its epoch change as running or current for this node.

  So a stale read cannot erase what is still needed. A snapshot at least as new as the stored version shows the attempt the node takes part in as running (kept), FAILED (final), current (kept) or previous (buffer window), or no longer shows it because it was rolled back or is older than previous. So $A(\beta_i)$ and the dealer's seed die with $s_i$ (they carry its tag), and old shares are never erased before DONE. **A FAILED attempt's own material is erased as soon as the node sees it FAILED**: its epoch seed, and everything tagged with it: received $b_j(\beta'_k)$ / $f_j(\beta_k)$, a reconstructed $x$ and any share assembled in it. What an old holder kept of the failed attempt's dual sessions ($a_j(\beta_i)$, the dealer's seed) carries the old tag and stays until $s_i$ is erased, so each failed DKR attempt leaves that much (about 0.55 MB per old position and per dual session) until the epoch ends. $\rho_i$ never leaves memory; $x = \Delta(0)$ is stored as `recon-players/<recon session>/result` with the DKR's epoch change tag and erased with it. Old shares are untouched.
- **Lost seed.** A node whose registered key for the running attempt has no seed in its store cannot replace it within the attempt (a holder registers once per attempt); it does not ACK, its positions are revealed, and it sits out until the next attempt, where it registers a key from a new seed. A node that lost its old share sits out the DKR as an old holder (it does not deal and serves no aggregate share) and gets a new share as a new holder.

### 6.6 Off-chain delivery: recipients pull

Nothing is pushed: the party that is missing something asks for it and drives the retries, and nodes accept no unsolicited large uploads. Every node serves, at its **peer endpoint** (registered in `worker_config`, apart from its user endpoint), one `GET` path per item ([`wire-formats.md`](./wire-formats.md) §5.8): the protocol that has the item serves its path, and keeps serving it by asking again, since an item nobody asks to serve for 30 s stops being served. Handlers (user endpoint) are not involved.

| What | Who asks, when | Who answers, until | Useful to |
|---|---|---|---|
| `ct_{j,p}` (opening and $z$ inside, §6.1) | The holder of position $p$, once the session is in RECIPIENT_ACK (the commitment is on chain), with backoff until it stored it or the session left RECIPIENT_ACK | Dealer $j$, while the session is in RECIPIENT_ACK or DEALER_REVEAL. It stores nothing extra: after a restart it regenerates byte-identical ciphertexts from its dealing seed (derandomized X-Wing), so they still match the on-chain `ct_digests` | The holder of position $p$ (encrypted to it) |
| Aggregate share $y_i$ (§6.4 step 3) | Every old holder $j$, from every other, while the reconstruction is ACTIVE and it has not voted | Old holder $i$, once it holds all its source shares, while the reconstruction is ACTIVE. A withheld $y_i$ (position $i$ ACKed at most $f$ of the listed VSS sessions) is answered "never" | The other old holders (signed, not encrypted) |
| Reconstructed value $x$ (§6.4 step 4) | Every new holder (and any old holder that missed the vote), once the reconstruction is DONE | Every old holder that has it, until the DKR is over | Anyone (the value is public; the asker checks it against `result_hash`) |

- **Requests** are unsigned and name only the item (kind, session, position): anyone may ask for anything. A response is useless to anyone but the party it is for: a dealing is encrypted to its holder and checked against the on-chain digest, an aggregate share is signed by its sender and checked by the asker, the result is public and checked against `result_hash`.
- **Limits.** Requests are bodiless `GET`s (anything else is answered 405). The requester reads at most 4 MiB of an item (`MAX_RESPONSE_BYTES`) and 1 KiB of an error body, with a 30 s timeout per `GET`. It pulls dealings and aggregate shares from all peers at once; it fetches $x$ from the old holders one at a time until one answers.
- **Recipient side.** A pulled item is verified (ciphertext digest against the chain, X-Wing decryption, Π_LA against the commitments and `z_hash`; for an aggregate share, the sender's signature and position; for the result, its hash against `result_hash`). A dealing is **stored before its on-chain ACK**, and $x$ before the vote or the new holder's ACK; aggregate shares are kept in memory. Retries back off exponentially (1 s to 30 s); an answer "never" (HTTP 410) stops the retries for that item. After a restart a node simply pulls what its store is missing.
- **Liveness.** Every node needs an endpoint reachable by the other committee members. A node that cannot be reached as a dealer gets no ACKs and takes the reveal path; one that cannot be reached as an old holder counts as one of the $f$ missing aggregate shares.

---

## 7. PQ PRF request path

A client derives a 32-byte value for `(keypair_id, app contract, label)`. ACE does not authenticate the requester: the app's view decides, from an opaque proof, whether a request is served. Bytes: [`wire-formats.md`](./wire-formats.md) §3.

| Step | Who | What |
|---|---|---|
| 1. Read | Client | Reading rule (§2.5): `C::core::current()` → $X$, then `X::network::state_view_bcs()` (or the core's handoff while $X$ is not activated). From that one snapshot: the committee (`nodes`, each with `endpoint` and `epoch_key`), the secret (`secrets`, with a usage mask that contains 16, `USAGE__PILVI_DPRF_13824_Q318`) and `epoch_change` $E$ (must not be `@0x0`). $n$ = committee size, $f = \lfloor (n-1)/3 \rfloor$, $t = f + 1$. |
| 2. Prove | Requester | The client makes a fresh X-Wing response key. The requester builds, or gets from the app's backend, a `proof` the app's view accepts for `(label, BCS(response_enc_key))`, for example a signature over both by a key the app trusts. |
| 3. Send | Client | Builds `PqPrfRequestPayload { keypair_id, epoch_change: E, contract_id (Aptos), label, response_enc_key, proof }`. To every node $k$: `POST <endpoint_k>` with `hex(BCS(PqEnvelope { epoch, ct }))`: the epoch number in the clear, and `ct`, an X-Wing ciphertext of `BCS(WorkerRequest::PqPrf)` to `epoch_key_k` with associated data `"ACE-PQPRF-v1/request" ‖ E`. All nodes at once, 8 s timeout each. |
| 4. Open | Node | Looks up its key for `envelope.epoch` through the epoch index; none: 503. The envelope does not open with it: 400. Any envelope that is not X-Wing, or a variant other than 4: 400. `payload.epoch_change` must be the epoch change of the key that opened it (400). |
| 5. Preflight | Node | Holds a share of `(keypair_id, E)` (else 404, "sits out until the next resharing"); the secret's usage mask contains 16; `response_enc_key` is X-Wing; the contract is on Aptos (else 400). |
| 6. Check | Node | The app's view `<contract>::on_ace_prf_request(label, BCS(response_enc_key), proof)` returns `true`. Else 403. |
| 7. Answer | Node | Computes $x$ from the payload, $y = H(x)$, the partial $c_i$ = `ParEval(s_i, y)` and returns it X-Wing-encrypted to `response_enc_key` with associated data `"ACE-PQPRF-v1/response" ‖ SHA3-256(BCS(payload))`. |
| 8. Decode | Client | A response from node $k$ counts only if it decrypts under that associated data, parses as a partial and carries slot $k$. Once $t + f$ valid partials are in, it decodes: if some $t + f$ responders have every $t$-subset reconstructing to the same $V$, it outputs SHA3-256(`"ACE-PQPRF-v1/KDF"` ‖ $V$ ‖ $x$). If not, it waits for every node to answer or time out and tries again; then it fails; it never returns a value that up to $f$ faulty nodes could have chosen. |

- **The app's view must bind the response key.** Every node sees the proof of every request it serves. If the view accepted a proof with any `response_enc_key`, a node could send the same label and proof to the other nodes with a key of its own, decrypt their partials and compute the output. ACE cannot tell such a request from a genuine one; only the app's check can stop it ([`wire-formats.md`](./wire-formats.md) §3.4).
- The node never takes $x$ from the client: it recomputes it from the payload as `BCS("ACE-PQPRF-v1/input") ‖ keypair_id ‖ BCS(contract_id) ‖ BCS(label)`. $x$ names no requester; per-user separation is the app's, through the label.
- The associated data of the response binds the exact payload (epoch change, $x$, response key and proof), so a partial from another request or another epoch change cannot be mixed in.
- Requests keep working across an epoch change and a version switch: a client that read the previous epoch change is still served during the 30-second buffer window, and a switch changes neither epoch-change ids nor keys (§2.8).
