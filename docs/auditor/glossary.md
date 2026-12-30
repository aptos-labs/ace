# ACE Glossary

Definitions of terms and symbols used across the ACE specification documents. When a doc uses a term without further explanation, this is the source.

---

## Deployment and versions

- **Core** — The package `ace_core::core`, published once and immutable at the deployment operator's account $C$. It records which version runs the network (`current()`) and the handoff that version was given (`handoff()`). Readers hold only $C$. See [`protocols.md`](./protocols.md) §2.1.

- **Version** — The eight immutable packages of the network (`pke` through `network`), published at one resource account $X$ whose authentication key is zero. A version is **live** while the core points at it and it has been activated; only then does it run the network: `network::touch` and `new_proposal` abort otherwise, while sessions and views stay usable ([`protocols.md`](./protocols.md) §2.4).

- **Handoff** — The BCS value a version writes into the core when it hands the network to its successor, and that the successor imports at activation: epoch, committee, endpoints, epoch keys, epoch-change ids, secrets. The genesis state is a handoff too ([`wire-formats.md`](./wire-formats.md) §4.4).

- **Activation** — `X::network::activate()`, callable by anyone once the core points at $X$: imports the handoff and makes $X$ live.

- **Handover** — The end of an epoch change whose spec names another version: the old version writes the handoff and calls `core::update`, after which it is read-only.

- **Vetting** — The check a committee member runs (`ace contract vet`) before backing a switch: the target address has a zero authentication key, exactly the eight immutable packages, and modules byte-identical to a local rebuild ([`protocols.md`](./protocols.md) §2.7).

- **Genesis** — `core::initialize(first_version, genesis handoff)` by the deployment operator, then `activate`.

---

## Identifiers and labels

- **`keypair_id`** — The address of the `pq_dkg` session that created a secret. It names the secret for its whole lifetime, across every resharing and version switch.

- **Epoch-change id** — The address of one epoch-change attempt's `epoch_change` session object. Registrations, shares, seeds and requests name the attempt by it. A retried attempt has a new id. `0x0` means none. Not the epoch number.

- **`epoch`** — A `u64` counter on the network state, incremented each time an epoch change reaches DONE.

- **`contract_id`** — The app module that decides which requests are served: `(chain_id: u8, module_addr: address, module_name: string)` on Aptos. The node calls its `on_ace_prf_request(label, response_enc_key, proof)` view.

- **`label`** — Application-chosen bytes that scope a derivation within `(keypair_id, contract_id)`. The app's view receives it; the app puts in it whatever must separate outputs (a user, an object).

- **Derivation input `x`** — `BCS("ACE-PQPRF-v1/input") ‖ keypair_id ‖ BCS(contract_id) ‖ BCS(label)`, computed by both client and node from the request payload ([`wire-formats.md`](./wire-formats.md) §3.3).

- **Response key** — A fresh X-Wing key pair the client generates per derivation session. Nodes encrypt their partials to it. The app's view receives its BCS as `response_enc_key`, and the app's proof must bind it ([`wire-formats.md`](./wire-formats.md) §3.4).

---

## Roles and parties

- **App developer** — A team using ACE. Deploys the Aptos module with the access policy and integrates the SDK. Not a protocol participant.

- **Requester** — The end user who asks for a derivation with a proof the app's view accepts. ACE does not authenticate them.

- **Node / worker / operator** — Runs `network-node` for one account (one process, or a maintainer and handlers sharing a state store); holds an Ed25519 account key, one X-Wing key per epoch change, and Shamir shares of every current secret. Deals and receives shares in epoch changes and serves requests. "Worker" and "node" are used interchangeably.

- **Committee** — The nodes of the current epoch, $4 \le n \le 20$. Every threshold is derived from $n$ ([`protocols.md`](./protocols.md) §3.5).

- **Deployment operator** — Publishes the core, deploys the first version and runs genesis. Has no power over the network afterwards.

- **Version deployer** — Whoever deploys a version (`X::network::deployer()`). Has no power over it afterwards.

- **Dealer / recipient** — Per-`pq_vss` roles. The dealer commits to its polynomials and serves each recipient its opening; recipients verify and ACK on chain. In a DKG every node deals one session and receives in all; in a DKR every old node deals one dual session toward both committees.

---

## Cryptographic objects

- **Secret** ($r$) — A key of the Pilvi distributed PRF, a vector over $R_q$ that the committee holds Shamir-shared. Never assembled by any party.

- **Share** ($s_i$) — Node $i$'s Shamir share of a secret, about 538 KiB. Off chain, in the node's state store, under the epoch change that produced it.

- **Partial** ($c_i$) — `ParEval(s_i, H(x))`, what node $i$ returns for a permitted request (3043 bytes with its header).

- **Epoch key** — The X-Wing key a node registered with one epoch-change attempt (`epoch_change::register`). It receives that transition's dealings; after DONE it is the node's request-envelope key for the epoch.

- **Holder info** — A holder's X-Wing key (`pq_vss::HolderInfo`). A registration is one; every PQ session carries one per position, so it can be read and checked on its own.

- **$R_q$** — $\mathbb{Z}_q[X]/(X^{256}+1)$ with the ACE-PQPRF-v1 prime $q$ ($\log_2 q \approx 318.24$).

- **$\beta_i$** — The evaluation point of committee slot $i$, $X^{16 i}$ in $R_q$.

- **Mask** ($\rho$) — The fresh uniform value a DKR deals to both committees; old holders reconstruct $x = r + \rho$ (`pq_recon`), new holders subtract their share of $\rho$.

- **Aggregate share** ($y_i$) — Old holder $i$'s sum of its shares of the sharings a `pq_recon` session lists; in a DKR, $y_i = s_i + \rho_i$. The other old holders pull it, signed, and decode $x$ from $t + f$ of them.

---

## Sub-protocols and acronyms

- **VSS** — Verifiable Secret Sharing; here `pq_vss`, single or dual mode. See [`protocols.md`](./protocols.md) §6.1–§6.2.

- **DKG** — Distributed Key Generation; here `pq_dkg`, which creates a secret. See [`protocols.md`](./protocols.md) §6.3.

- **DKR** — Distributed Key Resharing; here `pq_dkr`, mask-and-open resharing of a secret from the old committee to the new one (pilvi `SPEC.md` §10, "Option C"). See [`protocols.md`](./protocols.md) §6.4.

- **Π_LA** — The linear-relation check that binds a dealing: a public polynomial $z$ and Fiat–Shamir scalars let anyone check a revealed opening against the commitments.

- **Pilvi** — The lattice-based distributed PRF the secrets belong to (ePrint 2025/1691); parameters frozen in `worker-components/pilvi/SPEC.md`.

- **PKE** — Public-Key Encryption. X-Wing (scheme 2) carries every point-to-point dealing, request and response. See [`cryptography/pke.md`](./cryptography/pke.md).

- **X-Wing** — The hybrid ML-KEM-768 + X25519 KEM used for every key of this network.

- **AEAD** — Authenticated Encryption with Associated Data.

- **KEM / KDF** — Key Encapsulation Mechanism / Key Derivation Function.

- **BCS** — Binary Canonical Serialization (Aptos). See [`wire-formats.md`](./wire-formats.md) §1.

---

## Proofs

- **Proof** — The opaque `proof` bytes of a PQ PRF request. ACE passes them, with the label and the response key, to the app's `on_ace_prf_request` view, which alone decides; the proof must bind the response key ([`wire-formats.md`](./wire-formats.md) §3.4).

- **Reconstruction hash** ($d$) — The 32-byte hash of a DKR's opened value $x$, bound to the `pq_recon` session (`pilvi::opening_digest`). Old holders vote for it; the first hash with $f + 1$ votes is the session's `result_hash`, and new holders check the $x$ they fetch against it ([`protocols.md`](./protocols.md) §6.4).

---

## Numeric constants and parameters

- **$n$, $n'$** — Committee size, current and next epoch ($4 \le n \le 20$).
- **$f$** — $\lfloor (n-1)/3 \rfloor$, the faulty nodes a committee of $n$ tolerates.
- **$t$** — Secret threshold, $f + 1$. A proposal passes with $n - f$ votes of the current committee.
- **ACK window** — 5 minutes (`pq_vss::ACK_WINDOW_MICROS`): the synchrony bound for recipients.
- **Dealing phase** — At most 20 minutes (`pq_vss::DEALING_PHASE_MICROS`).
- **Key wait** — 10 minutes for epoch keys (`epoch_change::KEY_WAIT_DEADLINE_MICROS`); overall transition deadline 1 hour.
- **Minimum epoch duration** — 30 seconds.
- **Buffer window** — 30 seconds after a new epoch during which nodes still serve requests for the previous epoch change.
- **$\kappa$** — Cryptographic security parameter; the primitives target $\kappa \approx 128$.
- **Per-node HTTP timeout** — 8 seconds in the SDK's request fan-out.

---

## Network and chain terms

- **L1** — The Aptos chain that hosts the core and the versions, orders every transition and provides the clock.
- **`chain_id`** — The Aptos chain identifier of the app's contract (1 = mainnet, 2 = testnet, 4 = localnet, …); the node calls the app's view on that chain.
- **View function** — A Move read-only function callable by RPC. Nodes, SDKs and the CLI read the core and the version's `state_view_bcs` this way.
- **Ledger version** — The chain version a view was read at (`X-Aptos-Ledger-Version`); nodes use it to ignore stale reads before erasing anything.
