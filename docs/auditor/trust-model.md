# ACE Trust Model

The threat model of the network: who is trusted, for what, what an adversary can do, and what is not protected.

Constructions: [`cryptography/`](./cryptography/). State machines: [`protocols.md`](./protocols.md). Terms: [`glossary.md`](./glossary.md).

---

## 0. Deployment model

The network is **permissioned**. The committee admits and removes nodes, creates and drops secrets, and switches versions, all by proposals that need $n - f$ votes of the current committee of $n$, $f = \lfloor (n-1)/3 \rfloor$ ([`protocols.md`](./protocols.md) §3.5). Nobody else controls the contracts: the core and every version are immutable, a version's account has no key, and the deployment operator's only act is genesis ([`protocols.md`](./protocols.md) §2). There is no on-chain reward, fee or stake for nodes; the design assumes they are motivated outside the protocol (a consortium that wants the service to exist, or compensation agreed off chain).

- **Admission is the committee's vote**, not stake, work or external identity. A committee quorum that admits unqualified nodes bypasses the network's security.
- **No on-chain accountability.** A node that misbehaves (wrong partials, no dealing, no ACKs) is removed by a proposal; there is no slashing.
- **Nodes trust each other institutionally.** The committee is small (4 to 20) and its members know each other.
- **Adversaries are a subset of the admitted nodes**, plus requesters, RPC providers and chain validators.

---

## 1. Actors

| Actor | What they hold | What they're trusted for |
|-------|----------------|--------------------------|
| **App developer** | The Aptos module with the `on_ace_vrf_request` view | A view that returns `true` only for legitimate requests. **Their module is the access gate; the network enforces what it says.** |
| **Requester** | An Aptos account | Nothing; requests are verified. |
| **Node operator** | An Ed25519 account key; one X-Wing key per epoch change; a Shamir share of every current secret; the state store holding seeds and shares | Running a node that (a) deals and receives honestly in epoch changes, (b) releases a partial only for requests that pass verification, (c) erases what the protocol says to erase, (d) vets a version before voting for it. |
| **Deployment operator** | The core account's key | Publishing the core and running a correct genesis. No power afterwards: `core::initialize` runs once, and the core is immutable. |
| **Version deployer** | Nothing after the deployment | Nothing; vetting shows the version's account has no key and its code matches the sources ([`protocols.md`](./protocols.md) §2.7). |
| **RPC provider** | The fullnode API a node or client reads | **Trusted to return correct view results and chain state.** The weakest link; see §3. |
| **Aptos validators** | The chain | Ordering, timestamps and the truth of contract state. The network's security reduces to the chain's. |

---

## 2. Core security claims

### Claim 1: Threshold privacy of secrets

> **No coalition of at most $f$ nodes of one committee learns a secret or can compute an output for an input no permitted request was answered for.**

This rests on Pilvi's security (LWR/LWE over the rank-54 module lattice; `worker-components/pilvi/SPEC.md`), Shamir privacy at threshold $t = f + 1$, at most $f$ revealed openings per committee in every dealing (the reveal cap), and the DKG and DKR arguments whose open proof obligations are listed in [`protocols.md`](./protocols.md) §6.4.

### Claim 2: Permission-gated partials

> **A node releases a partial for `(keypair_id, contract_id, account, label)` only if the account signed that exact payload with its current authentication key and the app's view `on_ace_vrf_request(label, account, origin)` returned `true`.**

Enforced by `worker-components/network-node/src/verify/` ([`wire-formats.md`](./wire-formats.md) §3.5). The node recomputes the derivation input from the signed payload; it never takes it from the client.

### Claim 3: No replay or redirection

> **A captured request cannot be replayed to obtain partials encrypted to another key, for another input, or under another epoch change.**

The signature covers the whole payload, including `epoch_change` and `response_enc_key`. Responses are encrypted to `response_enc_key` with associated data binding SHA3-256 of the payload.

### Claim 4: Robust output

> **With at most $f$ faulty responders, the client outputs the correct PRF value or fails; it never outputs a value the faulty nodes chose.**

The client accepts $V$ only if some $t + f$ responders have every $t$-subset reconstructing to $V$ ([`protocols.md`](./protocols.md) §7).

### Claim 5: No silent dealer cheating

> **A dealer whose shares are not consistent with its commitments is detected.**

Each recipient checks its opening against the hash commitment and the Π_LA relation before it ACKs. A recipient that does not ACK forces the dealer to reveal that opening on chain, where Move checks the commitment and the relation ([`protocols.md`](./protocols.md) §6.1). In a DKR, the mask's two sharings are bound by a shared $z_0$, and new holders agree on a digest of the opened value before the DKR is DONE ([`protocols.md`](./protocols.md) §6.4).

### Claim 6: Code integrity

> **Only code the committee voted in runs the network, and nobody can change it afterwards.**

The core and every package of a version are immutable; a version's account key is zero once it is deployed; the core moves only by the current version's own code at the end of an epoch change a proposal started. Each node vets the target version before it backs the switch ([`protocols.md`](./protocols.md) §2.7).

---

## 3. What each adversary can do (and what it can't)

| Adversary | Can | Cannot |
|-----------|-----|--------|
| **Requester** | Send any request to every node; choose any response key. | Obtain a partial for a request the app's view rejects. Obtain a partial for another account (the proof's account must be the payload's). Reuse a signature for another payload. |
| **Single malicious node** | Refuse to serve; return a wrong partial (robust decoding absorbs it); withhold its dealing (the dealing phase completes with $n - f$ dealers); see the metadata of requests it handles. | Compute an output alone. Corrupt a secret (dealings are checked; DKR digests must agree). Make other nodes accept a request (each verifies on its own). |
| **Coalition of at most $f$ nodes** | All of the above together. Make a DKG or DKR phase run to its deadline. | Learn a secret or an output. Make the client accept a wrong output. Make an epoch change succeed with inconsistent shares. Block a proposal ($n - f$ honest votes pass it). |
| **Coalition of $f + 1$ or more** | **Trust assumption broken.** Reconstruct any secret they hold shares of and compute any output. Block every proposal (fewer than $n - f$ votes remain). | — *(no protocol defense; mitigated by committee composition)* |
| **Coalition reaching the quorum $n - f$** | Pass any proposal: admit colluders, drop secrets, switch to a version of their choice (vetting by honest nodes does not stop a quorum). | — |
| **Deployment operator** | Write a bad genesis (a committee of their choice, or a handoff `activate` rejects, which leaves the core unusable). | Anything after genesis. |
| **Version deployer** | Deploy a version with different code at an address of their choice. | Have it voted in without vetting flagging it (non-zero key, extra or upgradable packages, modules that differ from the sources). Change it after deployment. |
| **RPC provider** | Return arbitrary view results and chain state to the node or client that queries it: forged authentication keys, a forged `true` from the app's view, a forged state view (wrong committee or keys to a client). | — *(defense: run your own fullnode or use one you trust; light-client verification and multi-RPC quorum are out of scope)* |

A client that reads a forged state view sends requests to the wrong endpoints and keys; robust decoding still refuses any output that fewer than $t + f$ consistent responders support, but a forged committee of the attacker's choosing can make it fail or answer with partials of a key the attacker controls. Clients must read from a fullnode they trust.

---

## 4. What is NOT protected

### 4.1 Metadata privacy

Every node sees, in each request it opens: the account, the app contract, the label, the secret, the origin and the response key. A node that logs requests can build a per-account access pattern. There is no mixing layer; the client sends the same request to every node.

### 4.2 Front-running and timing

Partials are encrypted to the requester's response key, so a node that delays its answer learns nothing from the others' answers. Ordering and front-running on the chain are those of Aptos.

### 4.3 Retired material

Shares, epoch seeds and DKR scratch values are erased by the node's retention rule ([`protocols.md`](./protocols.md) §6.5): the previous epoch change's material 30 s after the epoch ends, a FAILED attempt's as soon as it is seen FAILED. Erasure is the node's behaviour, not something the chain can check: a node that keeps its old shares keeps what it had. Forward security against a later leak of the account key holds because epoch decryption keys are erased with the epoch.

### 4.4 Sybil resistance and incentives

Out of scope: stake-based admission, per-request fees or rewards, slashing. A permissionless variant would be a different protocol.

### 4.5 Denial of service

`POST /` has a concurrency limit (`--max-concurrent`, 429 beyond it) and a 1 MiB body cap; the PQ pull route has a per-requester token bucket and a serving limit ([`protocols.md`](./protocols.md) §6.6). There is no per-source limit on `POST /`, no proof of work and no IP filtering; mitigations are operational (gateway rate limits, autoscaling).

### 4.6 Implementation faults

Out of scope for this model: Move / Rust / TS bugs that break format compatibility (covered by the tests in [`wire-formats.md`](./wire-formats.md) §7), a compromised machine during node setup, and side channels in the primitives' libraries.

### 4.7 Broken versions

Vetting shows that a version runs given sources; it does not show those sources are correct. A version whose epoch change cannot complete can never hand over to a fixed one. Every version must complete a full epoch change on a test network before a committee votes it in.

---

## 5. Cryptographic and system assumptions

| Primitive | Assumption | Used by |
|-----------|------------|---------|
| Pilvi distributed PRF | LWR/LWE hardness at the SPEC.md parameters; ROM for $H$ and the KDF | Secrets and partials |
| X-Wing (ML-KEM-768 + X25519), HKDF-SHA256, ChaCha20-Poly1305 | IND-CCA of the hybrid KEM if either component holds; AEAD security | Dealings, masked openings, requests, responses |
| SHA3-256 | Collision resistance; ROM for Fiat–Shamir | Commitments, `z_hash`, challenges, digests |
| Ed25519 and the Aptos account schemes | EUF-CMA | Proofs of permission; pull and opening signatures |
| Synchrony | Honest recipients ACK within 5 minutes; honest dealers finish within the 20-minute dealing phase | `pq_vss`, `pq_dkg`, `pq_dkr` ([`protocols.md`](./protocols.md) §6) |
| Aptos chain | BFT with an honest 2/3 supermajority | Ordering, clock, truth of view results |

---

## 6. Operator-side secret handling

| Material | Where | Lifetime |
|---|---|---|
| Account key (`--account-sk`, or `ACE_CONFIG_JSON.accountSk`) | The node's configuration | Long-lived |
| Epoch seeds, DKR seeds, shares, received openings | The state store (`--state-store`) | Per epoch change; erased by the retention rule |
| Epoch decryption keys and share digests | `/secrets` (maintainer → handler, in-memory) | While the epoch change is current or in the buffer window |

- The state store is the node's only copy of its shares. Losing it makes the node sit out until the next resharing; leaking it leaks this node's shares of the current secrets. See [`../operators/state-store.md`](../operators/state-store.md).
- The `/secrets` channel carries epoch decryption keys; it must stay private and authenticated (same host, private network or authenticated service-to-service calls).
- A leaked account key lets an attacker vote and propose as the node, and register an epoch key for the next attempt in its name. It does not reveal past epochs' traffic, whose decryption keys were erased.

---

## 7. The app's module is the truth

The node calls `<module_addr>::<module_name>::on_ace_vrf_request(label, account, origin)` through its configured RPC and serves the request only on `true`. It does not inspect the view's logic.

- A buggy view is a hole the network cannot close.
- An upgrade that broadens the view applies to every future request.

Apps should publish the module holding the view as immutable or under governance they trust; auditors of an app must check that module's upgrade policy.
