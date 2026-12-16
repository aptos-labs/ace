# ACE Protocols

This document describes the protocols ACE runs (sub-protocols + roles + the off-chain decryption-request flow), then drills into how each is realized as an on-chain state machine. For cryptographic primitives, see [`cryptography/`](./cryptography/). For wire formats, see [`wire-formats.md`](./wire-formats.md). For terms used without definition (`keypair_id`, `label`, `epoch`, dealer/recipient roles, etc.), see [`glossary.md`](./glossary.md).

> **Convention.** State-code values listed below are the literal `u8` constants in the corresponding Move module (`STATE__*`). Function signatures are abridged; see the source for full types.

---

## 1. Overview

### 1.1 Sub-protocols and what they do

ACE runs four orchestration sub-protocols plus one request/response flow. Each is described below at the conceptual level; the state-machine realizations are §2 onward.

- **VSS — Verifiable Secret Sharing** (single-dealer building block). One designated *dealer* commits to a secret-bearing polynomial of degree $t-1$ and distributes Pedersen-opened shares to $n$ designated *recipients*. After a synchrony window, the dealer publicly reveals openings for any recipient who failed to acknowledge. Outputs: a public commitment vector and per-recipient share-PKs that anyone can verify on-chain. Used as a primitive by DKG and DKR.

- **DKG — Distributed Key Generation.** Each member of the committee runs one VSS as dealer (and is a recipient in all $n$ VSS sessions). The joint master secret $s$ is the sum of the constant terms of the $\geq t$ contributing dealer polynomials; nobody ever holds $s$ in the clear. Each committee member ends up holding a Shamir share of $s$. Outputs: the master public key $\mathsf{mpk}$ on-chain, and one share per committee member off-chain (re-derivable from the on-chain VSS messages by that member).

- **DKR — Distributed Key Resharing.** Hands an existing master secret from an *old committee* $(C_{\text{old}}, t)$ to a *new committee* $(C_{\text{new}}, t')$ without $s$ ever existing in cleartext. Each old node runs a fresh VSS as dealer, *bound* by an on-chain resharing-challenge check to be resharing their actual current share (not a fresh secret). New shares are Lagrange combinations of the contributing old reshares at $x=0$. See [`cryptography/dkr.md`](./cryptography/dkr.md) for the construction and references.

- **Epoch-change orchestrator.** Runs zero-or-more DKRs (one per master secret being preserved) and zero-or-more DKGs (one per fresh master secret) in parallel, then signals the network module to advance the epoch. Triggered either by a passed proposal (committee change, fresh secret) or automatically when the current epoch's duration expires.

- **Decryption-request flow.** A user assembles a proof-of-permission, encrypts it (PKE) to each committee member's registered key, and POSTs to all of them in parallel. Each worker decrypts the request, verifies the proof against the user-specified contract on the appropriate chain, and (if accepted) returns a partial t-IBE identity decryption key share encrypted to a fresh ephemeral key the user supplied. The user assembles $\geq t$ valid shares and decrypts.

### 1.2 Roles

| Role | Who | What they do |
|------|-----|--------------|
| **App developer** | A team using ACE | Deploys the access-control contract; encrypts data; integrates the SDK in their app. Off-chain, no protocol participation. |
| **Encrypter** | An end user (or their app) | Computes a t-IBE ciphertext bound to `(keypair_id, contract_id, label)`. No on-chain action. |
| **Decrypter** | An end user | Constructs a proof-of-permission the contract will accept; runs the decryption-request flow. |
| **Operator** | Runs one worker process | Holds an Ed25519 account key + a PKE decryption key. Participates in DKG (as dealer + recipient), DKR (as dealer if in old committee, as recipient if in new committee), and serves decryption requests. |
| **Admin** | Controls the ACE contract | Bootstraps the initial epoch; can propose committee changes; cannot decrypt or hold shares. |
| **Aptos chain** | Validators | Hosts the orchestration state, agrees on every transition, provides timestamps, executes view functions truthfully. The chain *is* the trust anchor; see [`trust-model.md`](./trust-model.md). |

### 1.3 Why on-chain state machines?

ACE's sub-protocols are realized as Move state machines. This is a common pattern: **off-chain workers follow on-chain orchestration.** A few notes on why and what it costs:

- **Tamper-resistant transcript.** A round-based protocol like VSS / DKG / DKR needs every honest party to see the same messages and the same state at the same logical time. The chain provides this for free — every `vss::new_session(...)`, `vss::on_dealer_contribution_0(...)`, `on_share_holder_ack(...)` is a totally-ordered, BFT-agreed-upon, immutable record. ACE doesn't need a separate broadcast or BA primitive.
- **State-as-instruction.** Workers don't run their own copy of the protocol logic and try to reach consensus. Instead, each worker periodically reads the on-chain state and acts on whatever the contract says it should do next: "I'm in `STATE__RECIPIENT_ACK` and my Pedersen opening check passed → submit `on_share_holder_ack`". The contract is the single source of truth for "what step are we at".
- **Move's gas budget forces incremental progress.** A single Move transaction has bounded gas. Some on-chain steps (like deriving $n$ share-PKs by MSM after DC1, or computing Lagrange coefficients in DKR) don't fit in one txn. The state machines split this work over multiple `touch()` calls — anyone can `touch()`, each call ratchets state forward by one increment, the protocol completes when enough `touch()`es have happened. This is a realization detail; it doesn't affect security.
- **Clocks come from the chain.** `aptos_framework::timestamp::now_microseconds` gives every observer a consistent monotonic clock. Synchrony-bounded steps (e.g., the 10-second VSS ACK window) are enforced by comparing the chain's view of "now" against a recorded time, not by local wall-clock. A liveness halt of the chain stalls the timer too — a *liveness* concern, not a *safety* concern.

The cost: a small per-transaction gas footprint for every protocol step, and a dependency on the underlying L1 for liveness and order. The benefit: no separate consensus / broadcast / agreement infrastructure for ACE itself.

### 1.4 Map of Move modules

| Module | File | Purpose |
|--------|------|---------|
| `ace::worker_config` | `contracts/worker_config/sources/worker_config.move` | Each worker registers `(endpoint, pke_enc_key)` (v1 key, PKE schemes 0/1 only). Read by `vss::new_session`, `network::start_initial_epoch_v1`, etc. |
| `ace::vss` | `contracts/vss/sources/vss.move` | Single-dealer Verifiable Secret Sharing session. |
| `ace::dkg` | `contracts/dkg/sources/dkg.move` | Distributed Key Generation: composes `n` parallel VSS sessions. |
| `ace::dkr` | `contracts/dkr/sources/dkr.move` | Distributed Key Resharing: hands a secret from an old committee to a new one via `n_old` resharing-VSS sessions + Lagrange. |
| `ace::voting` | `contracts/voting/sources/voting.move` | Generic threshold-vote primitive. |
| `ace::epoch_change` | `contracts/epoch-change/sources/epoch_change.move` | Orchestrator that launches the DKR/DKG sessions for an epoch transition. |
| `ace::network` | `contracts/network/sources/network.move` | The top-level state: epoch, committee, active secrets, pending proposals. Drives `epoch_change`. |
| `ace::group` | `contracts/group/sources/group.move` (+ `group_bls12381_g1.move`, `group_bls12381_g2.move`) | Abstract `Element` enum over BLS12-381 G1 / G2; MSM, hash-to-curve, generators. |
| `ace::pke` | `contracts/pke/sources/pke.move` | Decoders for `EncryptionKey` / `Ciphertext` enums (no on-chain encrypt or decrypt). |
| `ace::pq_share_key` | `contracts/worker_config/sources/pq_share_key.move` | Each worker's one X-Wing key per epoch, registered for one transition attempt (its epoch-change id): receives the PQ dealings and masked openings of the transition, then is the epoch's request-envelope key (§9.5). |
| `ace::pq_rq` | `contracts/pq-vss/sources/pq_rq.move` | The $R_q$ arithmetic the PQ reveal check needs (rotations, scalar multiply-accumulate, Barrett). |
| `ace::pq_vss` | `contracts/pq-vss/sources/pq_vss.move` | Post-quantum VSS session: single-committee mode (DKG) and dual two-committee mode (DKR). §9. |
| `ace::pq_dkg` | `contracts/pq-dkg/sources/pq_dkg.move` | Post-quantum DKG over `pq_vss`. §9.3. |
| `ace::pq_dkr` | `contracts/pq-dkr/sources/pq_dkr.move` | Post-quantum resharing by mask-and-open over dual `pq_vss` sessions. §9.4. |

---

## 2. VSS — Verifiable Secret Sharing (single dealer)

A single dealer commits to a degree-`t-1` polynomial over `Fr` with Pedersen polynomial commitments and distributes privately-opened shares to `n` recipients. Used as a building block by DKG and DKR.

The state machine below implements §5 / Algorithm 1 of [Das, Xiang, Tomescu, Spiegelman, Pinkas, Ren — "Verifiable Secret Sharing Simplified", IACR ePrint 2023/1196](https://eprint.iacr.org/2023/1196), with the crypto-relevant implementation choices enumerated in [`cryptography/vss.md`](./cryptography/vss.md) §1.1 (Pedersen PCS, PKE-as-private-channel, the chain as broadcast channel, on-chain ACK, selective reveal as `Option<Opening>` vector, and a sigma linear-DLog proof tying reshared `p(0)` to the previous public key).

### 2.1 Session struct (abridged)

```move
struct Session {
    dealer: address,
    share_holders: vector<address>,
    threshold: u64,
    public_base_element: group::Element,            // base B; output is p(0) * B
    previous_public_key: Option<group::Element>,    // present only for resharing
    pcs_context: pedersen_polynomial_commitment::PublicParams,
    state_code: u8,
    deal_time_micros: u64,                          // set when DC0 arrives
    dealer_contribution_0: Option<DealerContribution0>,
    dealer_commitment_check: pedersen_polynomial_commitment::DegreeCheckState,
    share_holder_acks: vector<bool>,                // length = n
    dealer_contribution_1: Option<DealerContribution1>,
    next_public_key_to_verify: u64,
    public_keys: vector<group::Element>,            // p(i) * B over positions {0, ..., n}
}
```

### 2.2 State machine

```
   ┌──────────────────────┐
   │  STATE__DEALER_DEAL  │ ← new_session_entry()
   └──────────┬───────────┘
              │ on_dealer_contribution_0(payload)
              │   • verifies DC0 consistency proof if previous_public_key is present
              │   • starts Pedersen PCS degree check
              │
              │ touch()  (called repeatedly; advances degree check)
              │   • moves to RECIPIENT_ACK once the commitment degree check passes
              ▼
   ┌────────────────────────────┐
   │   STATE__RECIPIENT_ACK     │
   └──────┬─────────────────────┘
          │ on_share_holder_ack()  ← each recipient who Pedersen-verifies
          │ (toggles their ack flag; no state change)
          │
          │ on_dealer_open(payload)  ← after ACK_WINDOW_MICROS = 10s
          │   • requires ≥ threshold acks
          │   • requires every non-acker has a revealed opening in payload
          │   • records public keys and sigma proofs/openings for later verification
          ▼
   ┌──────────────────────────────────────┐
   │ STATE__VERIFY_DEALER_OPENING         │
   └──────┬───────────────────────────────┘
          │ touch()  (called repeatedly; one public key per call)
          │   for j in 0..n:
          │     if j == 0 or holder j ACKed: verify sigma proof for public_keys[j]
          │     else: verify revealed Pedersen opening and derive public_keys[j]
          │   when all n+1 positions done:
          ▼
   ┌──────────────────────┐
   │   STATE__SUCCESS     │     ← public_keys fully populated
   └──────────────────────┘
```

`STATE__FAILED` is defined (`vss.move:53`) but currently unreachable; the dealer-open path always converges given enough acks.

### 2.3 Entry function summary

| Function | Caller | Pre-state | Post-state | Notes |
|----------|--------|-----------|------------|-------|
| `new_session_entry(dealer, share_holders, threshold, public_base_element, previous_public_key)` | any | n/a | `DEALER_DEAL` | All share_holders must have a registered `pke_enc_key`. `previous_public_key=None` for fresh DKG; `Some(s · B)` for resharing. |
| `on_dealer_contribution_0(session_addr, payload)` | session.dealer only | `DEALER_DEAL` | `DEALER_DEAL` | Stores DC0 and starts the touch-driven Pedersen degree check. Aborts if resharing is expected and the DC0 consistency proof is missing or invalid. |
| `on_share_holder_ack(session_addr)` | any holder in `share_holders` | `RECIPIENT_ACK` | (same) | Toggles `share_holder_acks[idx] = true`. |
| `on_dealer_open(session_addr, payload)` | session.dealer only | `RECIPIENT_ACK`, `now ≥ deal_time_micros + 10s`, `acks ≥ threshold`, every holder either acked or revealed | `VERIFY_DEALER_OPENING` | Reveals Pedersen openings for every non-acker. |
| `touch(session_addr)` | any | `DEALER_DEAL` or `VERIFY_DEALER_OPENING` | next state when finished | Advances either the DC0 degree check or one DC1 public-key verification per call. |

### 2.4 Failure modes and operator response

- **Dealer never sends DC0.** Session stuck in `DEALER_DEAL`. The composing protocol (DKG / DKR) tolerates this — only `t` of `n` VSS need to complete. The owning DKG `touch` will see this VSS not in `STATE__SUCCESS` and skip it.
- **Recipient cannot decrypt the share message** (PKE decryption fails or Pedersen opening verification fails). Recipient MUST NOT call `on_share_holder_ack`. After the 10s window, dealer opens the share publicly; if the publicly-revealed opening also fails on-chain Pedersen verification, `on_dealer_open` aborts with `E_INVALID_REVEALED_SHARE` and the VSS session is unrecoverable. (Composing protocol then proceeds without this VSS.)
- **`< threshold` recipients ack within the window.** `on_dealer_open` aborts with `E_NOT_ENOUGH_ACKS`. The composing protocol skips this VSS.

---

## 3. DKG — Distributed Key Generation

`contracts/dkg/sources/dkg.move`. Composes `n` parallel VSS sessions: each worker is a dealer in one VSS and a recipient in all `n`. The joint master secret is `Σ_{k done} a_0^(k)` for the `t`+ contributing dealers; share `i` for worker `i` is `Σ_{k done} f_k(i+1)` where `f_k` is dealer `k`'s polynomial.

### 3.1 Session struct (abridged)

`dkg.move:43-56`

```move
struct Session {
    caller: address,
    workers: vector<address>,
    threshold: u64,
    public_base_element: group::Element,
    state: u8,
    vss_sessions: vector<address>,      // one per worker; built lazily
    done_flags: vector<bool>,            // populated when entering AGGREGATE
    secretly_scaled_element: Option<group::Element>,  // = master_pk; set when AGGREGATE entered
    share_pks: vector<group::Element>,   // one per worker; built lazily in AGGREGATE
}
```

### 3.2 State machine

```
   ┌──────────────────────┐
   │ STATE__START_VSSS    │ ← new_session_entry()
   └──────┬───────────────┘
          │ touch()  (lazy: one VSS::new_session per call)
          │   for idx in 0..n:
          │     vss::new_session(dealer = workers[idx],
          │                      share_holders = workers,
          │                      threshold,
          │                      base_point = public_base_element,
          │                      secretly_scaled_element = None)
          │   when idx == n:
          ▼
   ┌──────────────────────────────┐
   │  STATE__VSS_IN_PROGRESS      │
   └──────┬───────────────────────┘
          │ touch()
          │   done = count(vss::completed(vs) for vs in vss_sessions)
          │   if done >= threshold:
          │     done_flags := [vss::completed(vs) for vs in ...]
          │     master_pk := Σ vss::result_pk(vs) for done vs
          ▼
   ┌──────────────────────────────────┐
   │ STATE__AGGREGATE_SHARE_PKS       │
   └──────┬───────────────────────────┘
          │ touch()  (one share_pk per call)
          │   for j in 0..n:
          │     share_pks[j] := Σ vss::share_pks(vs)[j] for done vs
          │   when j == n:
          ▼
   ┌──────────────────────┐
   │   STATE__DONE        │
   └──────────────────────┘
```

Plus `STATE__FAIL` reached only via `cancel(caller, ...)` (`dkg.move:161-167`).

### 3.3 Worker behavior

Each worker monitors the network state (`network::state_view_v0_bcs`, or `state_view_v1_bcs`, which begins with the same bytes; §7.4), sees DKG sessions where it is in `workers`, and runs the matching dealer + recipient roles concurrently:

- **Dealer role** (`worker-components/vss-dealer/src/lib.rs`): builds `DealerContribution0` (commitments + per-recipient ciphertexts + dealer state ciphertext); after `ACK_WINDOW_MICROS`, builds `DealerContribution1` revealing openings for non-ackers.
- **Recipient role** (`worker-components/vss-recipient/src/lib.rs`): for each VSS where the worker is a holder, fetches DC0 from the chain, decrypts its share opening, runs Pedersen verification, calls `on_share_holder_ack` if good.
- **Touch role** (`worker-components/dkg-worker/src/lib.rs`): periodically calls `dkg::touch` to drive the state machine.

### 3.4 Output

After `STATE__DONE`:
- `master_pk = secretly_scaled_element` (call `dkg::params_for_resharing` or compose via `network::state_view_v0`).
- Each worker reads its share via `share_reconstruction::reconstruct_share` (`worker-components/vss-common/src/share_reconstruction.rs`):
  ```
  share_i := Σ_{k: done_flags[k]} decrypt_pke(dk, vss[k].private_share_messages[my_idx]).y
  ```
  and `share_pk_i = share_i · public_base_element` (also available on-chain in `dkg::share_pks`).

---

## 4. DKR — Distributed Key Resharing

`contracts/dkr/sources/dkr.move`. Re-distributes an existing master secret from an old committee `(current_nodes, current_threshold)` to a new committee `(new_nodes, new_threshold)`, **without** the secret ever existing in cleartext. Each old worker runs one resharing-VSS as dealer, with the resharing challenge bound to their own old share PK.

### 4.1 Session struct (abridged)

`dkr.move:26-48`

```move
struct Session {
    caller: address,
    public_base_element: group::Element,        // copied from previous DKG/DKR
    secretly_scaled_element: group::Element,    // = master_pk being reshared
    original_session: address,                  // root DKG (for keypair_id stability)
    previous_session: address,                  // direct predecessor (DKG or DKR)
    current_nodes: vector<address>, current_threshold: u64,    // old committee
    new_nodes: vector<address>,     new_threshold: u64,        // new committee
    state_code: u8,
    src_share_pks: vector<group::Element>,      // pre-fetched share_pks of previous_session
    vss_sessions: vector<address>,              // one per old node
    vss_contribution_flags: vector<bool>,
    lagrange_coeffs_at_zero: vector<group::Scalar>,
    share_pks: vector<group::Element>,          // per new node
}
```

### 4.2 State machine

```
   ┌──────────────────────┐
   │ STATE__START_VSSS    │ ← new_session_entry()
   └──────┬───────────────┘
          │ touch()  (lazy: one VSS::new_session per call)
          │   for idx in 0..n_curr:
          │     vss::new_session(dealer = current_nodes[idx],
          │                      share_holders = new_nodes,
          │                      threshold = new_threshold,
          │                      public_base_element = public_base_element,
          │                      previous_public_key = Some(src_share_pks[idx]))
          │     # ↑ this becomes the resharing binding target; dealer must prove
          │     #   p(0) maps to src_share_pks[idx] and opens V_0.
          │   when idx == n_curr:
          ▼
   ┌──────────────────────────────┐
   │ STATE__VSS_IN_PROGRESS       │
   └──────┬───────────────────────┘
          │ touch()
          │   done = #completed VSS
          │   if done >= current_threshold:
          ▼
   ┌──────────────────────────────────────┐
   │ STATE__CALC_LAGRANGE_COEFFS          │  (single touch)
   └──────┬───────────────────────────────┘
          │ touch()
          │   contributing := { j : vss_contribution_flags[j] }
          │   evals := { j+1 : j in contributing }    in Fr
          │   lagrange_coeffs_at_zero := { Π_{k≠i} (-evals[k])/(evals[i]-evals[k]) }
          ▼
   ┌──────────────────────────────────────┐
   │ STATE__AGGREGATE_SHARE_PKS           │
   └──────┬───────────────────────────────┘
          │ touch()  (one new-node share_pk per call)
          │   for new_idx in 0..n_new:
          │     share_pks[new_idx] := MSM(
          │         vss[j].share_pks[new_idx]  for j in contributing,
          │         lagrange_coeffs_at_zero
          │     )
          │   when new_idx == n_new:
          ▼
   ┌──────────────────────┐
   │   STATE__DONE        │
   └──────────────────────┘
```

The reshared master_pk is unchanged: `secretly_scaled_element` is copied from the previous session. Auditors can verify this by checking that `vss[j].result_pk()` for each contributing `j` equals `src_share_pks[j]`, and that the new committee can recover the same master secret via Lagrange-at-zero.

### 4.3 Worker behavior

Same three roles as DKG (dealer / recipient / touch) but each old-committee worker is also a dealer whose Pedersen commitment at position 0 is tied by sigma proof to the pre-published $P_j$ — the parent session's `src_share_pks[j]`. The on-chain consistency proof check forces the dealer's polynomial constant term `a_0` to equal `s_j` regardless of dealer behaviour.

---

## 5. Voting

`contracts/voting/sources/voting.move`. Generic `t-of-n` boolean voting primitive used by `network::new_proposal_v1` and `network::new_proposal`, which open every proposal's session with $t = n - f$ of the current committee of $n$ (§7.5). Trivial:

```
   STATE__ACCEPTING_VOTES → (touch passes when count(votes) ≥ threshold)
                          → STATE__PASSED
                          → (or owner.cancel())
                          → STATE__CANCELLED
```

A voter calls `vote(proposal_addr)` exactly once. `cancel(proposal_addr)` is owner-only.

---

## 6. epoch_change

`contracts/epoch-change/sources/epoch_change.move`. Orchestrates the multi-session sequence that an epoch transition needs: zero or more DKR (one per secret to reshare) + zero or more DKG (one per fresh secret in the new epoch).

### 6.1 Session struct (abridged)

```move
struct Session {
    caller, cur_nodes, cur_threshold,
    nxt_nodes, nxt_threshold,
    nxt_epoch_duration_micros,
    secrets_to_reshare: vector<address>,       // DKG/DKR session addresses
    new_secret_requests: vector<SecretRequest>,// usage + note per fresh secret
    state_code: u8,
    dkgs: vector<address>,
    dkrs: vector<address>,
}

// Next to it on the session object, for every session created by new_attempt
// (a separate resource so the v5 Session layout is unchanged). The session object's address is
// the attempt's epoch-change id (§9.5).
struct Attempt {
    involves_pq: bool,       // a PQ secret is involved (the attempt needs PQ keys)
    start_micros: u64,       // creation time: start of AWAIT_KEYS and of the overall deadline
    reshares_pq: bool,       // a PQ secret is reshared (old-committee keys are needed too)
    key_set: pq_vss::KeySet, // recorded when AWAIT_KEYS ends (§9.5)
    failure: u8,             // 0 = none, 1 = keys, 2 = sub-session failed, 3 = deadline
}
```

### 6.2 State machine

```
   STATE__AWAIT_KEYS (4)    → only if the transition involves a PQ secret (see §9.5): touch() waits until
                              every required node (nxt_nodes, plus cur_nodes if a PQ secret is reshared)
                              has a pq_share_key for exactly this attempt's epoch-change id, or until
                              KEY_WAIT_DEADLINE_MICROS (600 s) if then ≥ n'−f' of nxt_nodes (and, if a PQ
                              secret is reshared, ≥ n−f of cur_nodes) have one; below that → FAILED.
                              When it ends, the keys registered at that moment become the attempt's key set.
   STATE__START_DKRS (0)    → touch() lazily creates one dkr::new_session (BLS) or pq_dkr::new_session
                              (PQ, with the key set) per secret_to_reshare
   STATE__START_DKGS (1)    → touch() lazily creates one dkg::new_session (BLS) or pq_dkg::new_session
                              (PQ, with the key set) per new secret request
                              (each fresh BLS DKG uses a freshly-sampled basePoint via aptos_framework::randomness)
   STATE__AWAIT_SUBSESSION_COMPLETION (2)
                            → touch() polls; any sub-session failed → FAILED; all completed → DONE
   STATE__DONE (3)          → results() returns the new secrets list to network
   STATE__FAILED (5)        → terminal; results() aborts. Entered from AWAIT_KEYS (keys below threshold at
                              its deadline), from AWAIT_SUBSESSION_COMPLETION (a sub-session failed), or from
                              any non-terminal state once TRANSITION_DEADLINE_MICROS (1 h) has passed since
                              creation (checked by touch() and by check_failed(), which network::touch calls).
                              Every unfinished pq_dkg / pq_dkr (and v5 dkg) is cancelled.
```

`network::touch` creates every epoch change with `new_attempt`. Such a session always has an `Attempt` and the overall deadline; a BLS-only transition starts in START_DKRS. The session's address is the attempt's epoch-change id. The legacy `new_session` (no `Attempt`, no deadline) aborts with `E_PQ_REQUIRES_ATTEMPT` if a PQ secret is involved. A PQ committee outside $[4, 20]$ aborts at creation (`E_PQ_COMMITTEE_SIZE_UNSUPPORTED`). Views: `failed`, `failure_reason`, `deadlines_micros`, `requires_pq_keys`, `pq_needs_key(session, node)`, `key_set_of`, `awaiting_keys`.

**Deadlines.** `KEY_WAIT_DEADLINE_MICROS` = 10 min: a node registers its key with one transaction as soon as it sees the attempt, and the wait ends early once every key is present. `TRANSITION_DEADLINE_MICROS` = 1 h from creation (AWAIT_KEYS included): the slowest expected transition ($n = n' = 20$, a few PQ secrets) takes about 35 minutes in the worst case (the 10-minute key wait, a PQ dealing phase of at most 20 minutes, §9.3, and a few minutes for masked openings and digests); the deadline also covers sub-sessions that stall without failing (e.g. too few dealers ever complete).

---

## 7. network — committee, epoch, top-level state

`contracts/network/sources/network.move`. Owns the global ACE state singleton.

### 7.1 State

`network::State`

```move
struct State {
    epoch: u64,
    epoch_start_time_micros: u64,
    epoch_duration_micros: u64,
    cur_nodes: vector<address>,
    cur_threshold: u64,                       // BLS threshold of the current secrets (§7.5)
    secrets: vector<address>,                 // active DKG/DKR sessions
    proposals: vector<Option<ProposalState>>, // length = n+1 (admin slot at index n)
    epoch_change_info: Option<EpochChangeInfo>,
}
```

A `ProposalState` carries a `ProposedEpochConfig` (next nodes, next BLS threshold `bls_threshold(next n)`, fresh secret schemes, secrets to retain, target epoch) and the address of its `voting::Session`.

### 7.2 Driver: `network::touch`

`network::touch` and `network::start_epoch_change`

```
if epoch_change_info.is_some():
    if epoch_change::completed(info.session_addr):
        # apply results
        epoch     += 1
        cur_nodes  = info.nxt_nodes
        cur_threshold = info.nxt_threshold
        secrets   = epoch_change::results(info.session_addr).secrets
        proposals = []
        epoch_change_info = None
        epoch_start_time_micros = now()
        record the attempt as the current PQ epoch change, the old current as previous (§9.5)
    elif epoch_change::check_failed(info.session_addr):   # also applies the overall deadline
        # roll back: stay in the current epoch (committee, threshold, secrets unchanged)
        proposals[info.triggering_proposal_idx] = None    # if any: its proposer may propose again
        epoch_change_info = None                          # a new attempt may start
        emit EpochChangeAbandoned; the attempt is not recorded
    else:
        return  # epoch_change::touch is responsible for progress
else:
    # 1. Touch all open voting sessions (drains threshold-met proposals)
    for proposal in proposals: voting::touch(proposal.voting_session)
    # 2. Look for the first completed (PASSED) voting session
    for i, proposal in enumerate(proposals):
        if voting::completed(proposal.voting_session):
            epoch_change_info = epoch_change::new_attempt(
                cur_nodes, cur_threshold,
                proposal.proposal.nodes, bls_threshold(len(proposal.proposal.nodes)),
                proposal.proposal.epoch_duration,
                proposal.proposal.secrets_to_retain → reshare,
                proposal.proposal.new_secrets schemes,
            )
            return
    # 3. No proposal accepted; auto-rotate if epoch duration expired
    if now() ≥ epoch_start_time_micros + epoch_duration_micros:
        epoch_change_info = epoch_change::new_attempt(
            cur_nodes, cur_threshold,
            cur_nodes, bls_threshold(len(cur_nodes)),   # same committee
            epoch_duration_micros,
            all current secrets → reshare,
            no new secrets,
        )
```

Key invariants:
- `epoch_change_info.is_some()` is the in-flight epoch state. New proposals are rejected while it's set (`E_EPOCH_CHANGE_ALREADY_IN_PROGRESS`).
- A FAILED attempt never changes `epoch`, `cur_nodes`, `cur_threshold` or `secrets`. After a scheduled resharing fails, the epoch is still overdue, so the next `touch` starts a new attempt (a new `epoch_change` session, so a new epoch-change id).
- `network` sets `pq_share_key`'s protected epoch changes to (current, previous, the new session) when an attempt starts, and to (current, previous) at DONE and at FAILED, through the `RetentionGuard` capability it keeps in `PqRetentionGuard` at `@ace` (§9.5).
- A node can only have one open proposal per epoch (`E_YOU_ALREADY_PROPOSED_IN_THIS_EPOCH`). Admin has a separate slot.

### 7.3 Proposal validation

`network::validate_proposal` checks:
- `target_epoch == current epoch`
- $n \ge 2$, so that $t = \lfloor n/2 \rfloor + 1$ meets $t \ge 2$, $2t > n$, $t \le n$ (`E_INVALID_SECRET_SHARING_PARAMETERS`); v0 proposal bytes must carry exactly that $t$ (`E_THRESHOLD_NOT_DERIVED`, §7.5)
- All next nodes are in `worker_config`
- `epoch_duration_micros ≥ MIN_RESHARING_INTERVAL_SECS = 30s`
- All `new_secrets` schemes are recognized by `group::`
- `secrets_to_retain ⊆ current secrets`
- If a PQ secret is involved (retained or new): $4 \le n \le 20$, every node has some `pq_share_key` (the bootstrap key suffices, §9.5), and the `PqRetentionGuard` exists (`start_initial_epoch_v1` creates it; a network upgraded from an earlier release needs the admin's one-time `init_pq_retention_guard`, error `E_PQ_RETENTION_GUARD_MISSING`)

### 7.4 View functions

- `state_bcs() → Vec<u8>`: full `State` BCS.
- `state_view_v0_bcs() → Vec<u8>`: a richer composed snapshot. For each secret, fetches `(keypair_id, scheme)` via `dkg::keypair_id_and_scheme` or `dkr::keypair_id_and_scheme`. For each proposal, fetches `(votes, threshold)` via `voting::session_votes_and_threshold`. For an in-flight epoch change, includes `(nxt_nodes, nxt_threshold)` via `epoch_change::nxt_nodes_and_threshold`.
- `state_view_v1_bcs() → Vec<u8>`: the `state_view_v0_bcs()` bytes followed by the PQ epoch changes in effect (`PqEpochChanges { current, previous }`, `@0x0` for none) and, for the running epoch change, `epoch_change::requires_pq_keys` and `epoch_change::failed` (wire-formats §7). The network node reads it once per maintainer iteration and makes every network-level decision of that iteration from it, PQ key registration and erasure included (§9.5); the PQ client reads the current epoch change from it. On a contract that does not have this view yet, the network node reads `state_view_v0_bcs` instead and runs as v5, with no PQ work (no key registration, no erasure, nothing served), and looks for v1 again every 60 s.

`state_view_v0_bcs` is the SDK's primary read path (`ts-sdk/src/network/index.ts`).

### 7.5 Committee size and thresholds

Nobody chooses a threshold. Every threshold is a function of a committee size $n$, with $f = \lfloor (n-1)/3 \rfloor$ the number of faulty nodes the committee tolerates:

| Threshold | Value | Computed in | Applied to |
|-----------|-------|-------------|------------|
| Proposal quorum | $n - f$ of the current committee | `network::proposal_quorum` | the `voting::Session` of every proposal (`network::submit_proposal`) |
| BLS secret threshold | $\lfloor n/2 \rfloor + 1$ | `network::bls_threshold` | `cur_threshold` at `start_initial_epoch_v1`; `nxt_threshold` of every epoch change, proposed or scheduled (`network::start_epoch_change`) |
| PQ secret threshold | $f + 1$ ($4 \le n \le 20$) | `pq_vss::derived_threshold` | every `pq_dkg` / `pq_dkr` session (§9) |

For example $n = 4$: quorum 3, BLS 3, PQ 2; $n = 5$: quorum 4, BLS 3, PQ 2; $n = 7$: quorum 5, BLS 4, PQ 3. A committee of 3 or fewer has $f = 0$, so a proposal needs every node's vote.

$\lfloor n/2 \rfloor + 1$ is the smallest $t$ the BLS sessions accept ($t \ge 2$, $2t > n$, $t \le n$), so every committee needs $n \ge 2$ (`E_INVALID_SECRET_SHARING_PARAMETERS`). The proposal quorum is independent of both secret thresholds.

**Entry points.**

- `start_initial_epoch_v1(ace, nodes, resharing_interval_secs)`: admin; starts epoch 0 with `cur_threshold = bls_threshold(n)`.
- `new_proposal_v1(proposer, proposal_bcs)`: admin or a current node; `proposal_bcs` is the v1 proposal byte format, which has no threshold (wire-formats §7). The stored `ProposedEpochConfig.threshold` is `bls_threshold(len(nodes))`.
- `start_initial_epoch(ace, nodes, threshold, resharing_interval_secs)` and `new_proposal(proposer, proposal_bcs)` (v0 bytes, with a `threshold` field) take a threshold and abort with `E_THRESHOLD_NOT_DERIVED` (24) unless it equals `bls_threshold(n)`; otherwise they behave exactly like the v1 entry points.

**Existing BLS secrets.** An epoch change's `nxt_threshold` is always `bls_threshold(len(nxt_nodes))`, whatever `cur_threshold` is. On a network whose `cur_threshold` is another value, the next epoch change (proposed or scheduled) reshares every BLS secret from `cur_threshold` to the derived value: each DKR session reconstructs from `current_threshold` old dealers and deals new shares with `new_threshold` (§4). A proposal's voting session keeps the quorum it was created with.

---

## 8. End-to-end decryption-request flow

The full flow that turns a user's "decrypt this ciphertext" intent into plaintext.

### 8.1 Encrypt (client side)

1. SDK reads on-chain state via `network::state_view_v0_bcs()` to find the active `(keypair_id, master_pk, scheme, epoch)` for the application's chosen `keypair_id`.
2. SDK validates that `master_pk`'s group matches the chosen t-IBE scheme (`tibe::MasterPublicKey::fromGroupElements`).
3. Computes IBE identity: `identity = keypair_id || BCS(contract_id) || BCS(label)`.
4. Encrypts via `tibe::encrypt(master_pk, identity, plaintext)` ([`cryptography/t-ibe.md`](./cryptography/t-ibe.md)).

The output `Ciphertext` is what the application persists / publishes.

### 8.2 Decrypt — basic flow (Aptos)

```
SDK                                    Workers (n in committee, threshold t)
─────────────────────────────────      ─────────────────────────────────────────
(1) Generate ephemeral PKE keypair
    (encryptionKey, decryptionKey)

(2) Build DecryptionRequestPayload =
    { keypairId, epoch, contractId,
      label, ephemeralEncKey }

(3) User signs `pretty(payload)`
    with their Ed25519 account

(4) Build DecryptionBasicFlowRequest =
    { payload-fields ||
      AptosProofOfPermission { userAddr,
        pk_scheme=0, pubkey, sig_scheme=0,
        sig, fullMessage } ||
      tibe_scheme }

(5) PKE-encrypt that BCS body to each
    worker's registered enc_key.

(6) HTTP POST /  hex-encoded ciphertext
    in parallel to ALL committee workers.
                                       (7) PKE-decrypt with worker's pke_dk
                                       (8) bcs::from_bytes::<WorkerRequest>
                                           → DecryptionBasicFlowRequest
                                       (9) verify_basic:
                                           a. verifySig: fullMessage contains
                                              (or hex-contains) pretty(payload),
                                              and Ed25519 verify
                                           b. checkAuthKey: SHA3-256(pk||0x00) ==
                                              on-chain authentication_key for userAddr
                                              (a + RPC call)
                                           c. view-call
                                              {moduleAddr}::{moduleName}::on_ace_decryption_request
                                              (label, userAddr, origin) → expects true
                                       (10) Look up cached share for (keypairId, epoch)
                                            → (scalar_le32, group_scheme)
                                            assert t_ibe_scheme_group(tibe_scheme)
                                                == share.group_scheme
                                       (11) eval_point := my position in cur_nodes + 1
                                       (12) Compute idk_share = scalar · hashToCurve(identity)
                                            in G2 (group_scheme 0) or G1 (group_scheme 1)
                                       (13) Encrypt response = pke_encrypt(
                                                ephemeralEncKey, BCS(idk_share))
                                       (14) HTTP 200 hex-encoded ciphertext

(15) For each response: PKE-decrypt
     with ephemeral decryptionKey;
     run share-verification pairing
     check against on-chain share_pks.

(16) When ≥ t valid shares collected,
     Lagrange-reconstruct full IDK
     and run t-IBE decrypt.
```

### 8.3 Decrypt — basic flow (Solana)

Steps 1-2 and 5-16 are identical. Steps 3-4 and 9 differ:

3'. User builds a Solana txn that calls a known program-id with instruction data containing `build_full_request_bytes(keypair_id, epoch, encKey, label)` (`ace-anchor-kit/src/lib.rs:28-36`). They sign that txn but do NOT submit it to the chain. The ACL program is a no-op happy-path; the txn is structurally valid + recently-blockhash-bound but never lands.

4'. Build `DecryptionBasicFlowRequest` with `SolanaProofOfPermission { inner_scheme, txn_bytes }` plus `tibe_scheme`.

9'. `verify_solana`:
- Parses the Solana txn (legacy or versioned).
- Asserts exactly one instruction with `program_id == contract_id.program_id`.
- Asserts the instruction data carries `build_full_request_bytes(...)` matching the worker's reconstruction.
- Calls Solana `simulateTransaction` with `sigVerify=true, commitment=confirmed`. A success means the chain accepted the user's signature, the program ran without error, and the recent-blockhash is fresh.

The Solana ACL program is responsible for asserting access (e.g. that a payment Receipt PDA exists owned by the ACL program). The worker doesn't sandbox the program — it just trusts `simulateTransaction`.

### 8.4 Decrypt — custom flow (Aptos)

Steps 1-2 are identical. Step 3 differs: instead of an Ed25519 signature, the user supplies a `payload: Vec<u8>` that the contract's `on_ace_decryption_request_custom_flow(label, encPk, payload) -> bool` will verify.

The `DecryptionCustomFlowRequest` carries `CustomFlowProof::Aptos(payload)` plus `tibe_scheme`. The worker view-calls `on_ace_decryption_request_custom_flow(label, encPk, payload)` on the chain via the configured RPC.

A typical use: payload is a Groth16 ZK proof bound to `encPk` so a captured proof cannot be reused with a different ephemeral keypair.

### 8.5 Decrypt — custom flow (Solana)

Same shape but the proof is again a structurally-valid Solana txn that calls an `assert_custom_acl` instruction; the worker decodes `CustomFullRequestBytes` from the instruction data and matches all five fields (`keypair_id, epoch, enc_pk, label, payload`) against its reconstruction. Then `simulateTransaction`.

### 8.6 Latency, timeouts, and partial response

The SDK fans out to all $n$ workers in parallel via `Promise.all` over fetches with a per-worker 8-second `AbortController` timeout. There is **no short-circuit on $t$ valid shares** — the SDK waits for every worker (success, HTTP error, or 8s timeout) before assembling the share set:

- Latency = max over the $n$ per-worker round-trips, capped by the 8s individual timeout.
- Concretely: with $t = 3, n = 4$, three workers responding in 1s and the fourth in 5s → the user gets the plaintext at $\approx 5\,\text{s}$, not 1s.
- A worker that takes longer than 8s contributes `null` (counts as a non-responder) and the SDK keeps the rest.

After collection, the SDK filters out failed/null responses and verifies each remaining share against the on-chain share-PK list (pairing check from [`cryptography/t-ibe.md`](./cryptography/t-ibe.md) §1). If $\geq t$ valid shares remain, it Lagrange-reconstructs the IDK and runs t-IBE decrypt. Otherwise it errors and the client may retry (typically with a fresh ephemeral keypair).

A future optimization (not in this version): switch to a t-of-n short-circuit (`Promise.any` with quorum) so latency tracks the $t$-th-fastest response instead of the slowest.

---

## 9. Post-quantum threshold-PRF secrets (`pq_vss`, `pq_dkg`, `pq_dkr`)

Secrets with a post-quantum usage (`secret_usage::usage_is_pq`, today only the Pilvi dPRF) use separate session modules. These modules have no group elements, no Pedersen commitments and no share PKs. Dealings are bound by SHA3-256 hash commitments and by the Π_LA linear-relation check over $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$ (`pq_rq`). Shares never touch the chain. Thresholds are never configured: a committee of $n$ nodes ($4 \le n \le 20$) has $f = \lfloor (n-1)/3 \rfloor$ and $t = f + 1$. `epoch_change` dispatches PQ secrets to `pq_dkg` / `pq_dkr` and ignores `nxt_threshold` for them. The byte layouts are in [`wire-formats.md`](./wire-formats.md) §11.

**Network model.** The PQ protocols assume a **synchronous** network; their safety relies on it.
- **The bound is the ACK window** (`pq_vss::ACK_WINDOW_MICROS`): an honest recipient fetches, verifies, stores and ACKs its share within the window after the dealer's commit. An honest dealer finishes its session (commit, then the reveal path for non-ACKers) within the dealing phase of `pq_dkg` / `pq_dkr` (`pq_vss::DEALING_PHASE_MICROS`, §9.3).
- **An honest node that misses the window counts toward $f$.** Its shares may be published by the reveal path (§9.1), so for privacy it is treated like a corrupted node. A node with no key in the attempt's key set (§9.5) is in the same position.
- **Detection is partial.** Under synchrony every honest dealer's session succeeds, so at least $n - f$ do. `pq_dkg` and `pq_dkr` FAIL an attempt with fewer (§9.3), and the epoch change rolls back and retries. That check catches some violations of the model, not all: an honest node that missed the window can be revealed while every session still succeeds.
- **The values: ACK window 5 minutes, dealing phase 20 minutes.** Both cover a node restart or an RPC outage of a few minutes; a node that is away longer during the window becomes one of the $f$. They cost time only when a node really is offline or misbehaving: when everyone ACKs, a session succeeds at once, and the dealing phase closes as soon as no session is open. The worker works on all its sessions at once (below) and sends its ACKs concurrently, each transaction waiting for its commit (about 1–2 s on mainnet). At $n = 20$ a node in both committees of a DKR sends up to 40 ACKs per PQ secret; with 16 transactions in flight, $k$ PQ secrets in one transition take $\lceil 40k/16 \rceil$ rounds of commits (3 for one secret). The rest of the window is for restarts and outages. The dealing-phase budget is in §9.3.
- **The worker.** Each tick starts the node's work and returns: every session and role (recipient positions, dealer, old holder, new holder) runs as a task of its own, so a slow item (a reveal path, a peer that does not answer, a transaction waiting to commit) holds up nothing else, including sessions that appear while it runs. An item still running is not started again by the next tick. Per node, at most 16 chain reads and 16 transactions are in flight, plus 8 reveal-path transactions on a budget of their own, so a dealer's reveal path never delays its ACKs; and at most one pull per peer (§9.6). Transactions are orderless (a per-process nonce instead of a sequence number), so concurrent ones do not conflict; the uploads `pq_vss` requires in order ($z$, then each opening, chunk by chunk) are sent one after another.

### 9.1 `pq_vss` single-dealer session

`contracts/pq-vss/sources/pq_vss.move`. One dealer shares a vector of 54 $R_q$ polynomials of degree $\le t-1$ (plus the Π_LA mask polynomial $r$) to $n$ recipients. Recipient $k$ gets its opening (55 $R_q$ elements and a 32-byte salt) point-to-point, encrypted with X-Wing to its pinned `pq_share_key`, together with the public Π_LA polynomial $z$: it **pulls** the ciphertext from the dealer once the commitment is on chain (§9.6).

**$z$ by hash.** The chain stores only `z_hash` = H($z$), never $z$ itself, in the normal path. Each recipient checks the $z$ it received against `z_hash`, and the opening against $c_k$ and $z(\beta_k)$, before it ACKs. A recipient that did not get a matching $z$ does not ACK. $z$ goes on chain only on the reveal path, uploaded once per session. This is enough because Π_LA needs every recipient to check against the same $z$, not $z$ on chain: all honest recipients compare with the same `z_hash`, so they use the same $z$. The Fiat–Shamir challenge is computed from the commitments alone, so it does not change. In the normal path this keeps $z$ ($t$ elements of $R_q$, or $t + t' - 1$ in a dual session, about 10 KB each) off chain.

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

State code 1 (formerly `DEALER_POST_Z`) is retired, and the other codes keep their values.

**Stuck dealers need no per-session deadline.** A dealer that never commits, or never finishes uploading $z$ or its reveals, leaves its session open. `pq_vss` does not move it to FAILED by itself. The deadline lives one level up: `pq_dkg` and `pq_dkr` close their dealing phase at the latest `DEALING_PHASE_MICROS` after it started, leave such a session out of $Q$ / $Q_\rho$ and cancel it (§9.3).

- **Reveal cap.** The reveal phase (the first `on_dealer_upload_z`) may start only if at most $f$ recipients did not ACK. Every non-ACKer must then be revealed, so at most $f$ openings ever become public. Non-ACKers count toward the cap whether or not they are faulty.
- **Relation check.** On the last chunk of opening $p$, the chain recomputes $c_p$ from the revealed elements and salt, and checks $e_{54} + \sum_{m<54} d_m e_m = z(\beta_p)$ in $R_q$, using the uploaded $z$ that already matched `z_hash`. Here $\beta_p = X^{16p}$, so evaluation is signed rotations plus scalar multiply-accumulate; there is no ring multiplication.
- **Cancellation.** `cancel(caller, session)` succeeds only for the object owner, i.e. the `caller` passed at creation. On a non-terminal session it sets `STATE__CANCELLED`, after which every dealer and recipient entry point aborts with `E_WRONG_STATE`. On a terminal session it is a no-op. `pq_dkg` and `pq_dkr` cancel the sessions still open when their dealing phase closes (§9.3, §9.4). `pq_dkg::cancel` / `pq_dkr::cancel` (called by `epoch_change` on FAILED) cancel every open session of theirs.
- **Recipient keys.** A session pins one `pq_share_key` per position at creation (`recipient_keys: vector<Option<address>>`): `some(ec)` is the key the holder registered for epoch change `ec`, `none` means the position has no key. `pq_dkg` and `pq_dkr` create their sessions with `new_session_with_pins` / `new_dual_session_with_pins`, taking the pins from the attempt's key set (`pq_vss::KeySet`, recorded by `epoch_change` when AWAIT_KEYS ends): a holder's pin is `some(<the attempt's epoch-change id>)` if it had a key registered for exactly that epoch change at that moment, `none` otherwise. Every session of the attempt pins the same keys, and later registrations are ignored. A position with no key gets no ciphertext (its `ct_digest` is ignored), cannot ACK (`E_NO_KEY_PINNED`), and is served by the reveal path, so it counts toward the reveal cap $f$ (per segment). (`new_session` / `new_dual_session` pin each holder's latest key; for direct use and tests.)

### 9.2 `pq_vss` dual (two-segment) session

`pq_vss::new_dual_session(caller, dealer, old_holders, new_holders)`, used only by `pq_dkr`. The dealer shares one fresh mask $\rho$ to two committees at once:

- toward the $n$ old holders with polynomials $a^{(m)}$ of degree $\le t-1$, and
- toward the $n'$ new holders with polynomials $b^{(m)}$ of degree $\le t'-1$,
- with $a^{(m)}(0) = b^{(m)}(0)$. Here $t$ and $t'$ are derived from $n$ and $n'$ separately.

Together the two sharings form one codeword of a linear code of dimension $t + t' - 1$, and Π_LA runs over that code without change. The differences from single mode are:

| Aspect | Dual session |
|---|---|
| Positions | Global: old holder $i$ is position $p = i$, new holder $k$ is $p = n + k$. `share_holders` = `old_holders ++ new_holders`; every per-position vector has $n + n'$ entries, old segment first. |
| Overlap | An address may appear once in each segment (a node in both committees holds two positions). Duplicates inside one segment are rejected. |
| Evaluation points | Restart per segment: position $i$ uses $\beta_i$, position $n + k$ uses $\beta_k$. |
| Threshold fields | `Session.threshold` = $t$. A `DualSegments` resource next to `Session` holds $n$ and $t'$. |
| Challenge | Own domain `ACE-PQVSS-v1/dual-challenge`, binding $n, n', t, t'$ and all $n + n'$ commitments. |
| $z$ | Off chain, committed by `z_hash` and uploaded only on the reveal path, as in single mode. $t + t' - 1$ elements laid out $[z_0, z^a_1..z^a_{t-1}, z^b_1..z^b_{t'-1}]$. Position $i$ is checked against $(z_0, z^a_1, ..)(\beta_i)$, position $n + k$ against $(z_0, z^b_1, ..)(\beta_k)$. The shared $z_0$ is what enforces $a(0) = b(0)$. |
| ACK | `on_share_holder_ack_at(recipient, session, position)`. The address-based `on_share_holder_ack` aborts (`E_POSITION_REQUIRED`) because an address may hold two positions. |
| Reveal cap | Per segment: the reveal phase needs at most $f$ non-ACKers among old positions **and** at most $f'$ among new positions. |
| Success | Every position of both segments ACKed or verified. |

The state codes, the $z$-by-hash commit and the reveal path are the same as in §9.1. Single-mode sessions have no `DualSegments`; their commitment and challenge formats and their checks do not depend on the dual mode.

### 9.3 `pq_dkg`

`contracts/pq-dkg/sources/pq_dkg.move`. Same shape as `dkg` (§3): every worker deals one single-mode `pq_vss` toward all workers, and $s_k = \sum_{j \in Q} f_j(\beta_k)$ is computed off chain. No public key is produced. `new_session(caller, workers, expected_usage, note, key_set)` records the attempt's epoch-change id (`Session.epoch_change`) and the pins of its key set (`Session.worker_keys`); every VSS session pins exactly those (§9.1). The worker stores $s_k$ under the attempt's epoch change and derives its dealing seed from that epoch change's epoch seed (§9.5).

**Dealing phase: wait for a deadline, then take every success.** There is no race to finalize. The touch that moves the session to VSS_IN_PROGRESS (all $n$ VSS sessions created) records `vss_start_micros`. The phase ends at the latest at `vss_start_micros + DEALING_PHASE_MICROS` (`pq_vss::dealing_phase_micros()`). `touch` applies `pq_vss::dealing_phase_result`, the rule `pq_dkr` uses too (§9.4), with $f = \lfloor (n-1)/3 \rfloor$:

| Condition at a `touch` | Outcome |
|---|---|
| No session is open (each SUCCESS, FAILED or CANCELLED) and at least $n - f$ succeeded | DONE early, $Q$ = every successful session |
| The deadline passed and at least $n - f$ succeeded | DONE, $Q$ = every successful session; every session still open is cancelled |
| The deadline passed with fewer than $n - f$ successes | FAIL |
| Fewer than $n - f$ sessions can still succeed (the others FAILED or were cancelled) | FAIL at once |
| Otherwise | keep waiting |

Every session still open is cancelled whenever the phase closes (DONE or FAIL). The creator's `cancel` (`epoch_change` on FAILED) also moves the DKG to FAIL. Workers `touch` again once the deadline has passed, whatever their rotating slot, since the chain closes the phase only on a `touch`.

*Rationale.* Under synchrony every honest dealer succeeds: at most $f$ recipients are faulty, and the dealer can always reveal them (the reveal cap is $f$). So at least $n - f$ sessions succeed, and fewer means the model was violated in this attempt: the DKG FAILS, and the epoch change rolls back and retries. Privacy needs only $t = f + 1$ dealings in $Q$ (one honest dealer), which $n - f \ge 2f + 1$ implies. The check does not catch every violation (see the network model above).

*Deadline.* 20 minutes covers an honest dealer's worst case with margin: its commit delayed by its own restart (up to about 5 minutes), the 5-minute ACK window, the worker's 20 s reveal grace, then $z$ (at most 3 transactions, in order) and up to $f$ reveals per segment of 11 transactions each (each in order, the reveals in parallel). A dual session at $n = n' = 20$ has up to 135 such transactions; with 8 reveal-path transactions in flight that is about $3 + \lceil 132/8 \rceil = 20$ rounds of commits, under a minute at 1–2 s per commit, and about $3 + \lceil 132k/8 \rceil$ rounds when a node reveals in $k$ sessions at once. That is about 11 minutes in all for one session; the rest is margin. A whole transition then takes at worst about 35 minutes (the 10-minute key wait, the 20-minute dealing phase, a few minutes for masked openings and digests), inside the 1-hour overall deadline (§6.2).

### 9.4 `pq_dkr`: mask-and-open resharing

`contracts/pq-dkr/sources/pq_dkr.move`. This is mask-and-open resharing (called "Option C" in the code and in `worker-components/pilvi/SPEC.md` §10). In v5's `dkr` (§4), each old holder reshares its own share and proves that the new polynomial's constant term is that share ([`cryptography/dkr.md`](./cryptography/dkr.md) §2). That proof needs homomorphic commitments, and `pq_vss` has only hash commitments. Mask-and-open needs no such check: no old holder reshares its own share, so there is no constant term to check. Instead, the old committee deals a fresh uniform mask $\rho$ to both committees, as $A$ toward the old committee and $B$ toward the new one, with $A(0) = B(0) = \rho$. Each old holder adds its share of the mask to its share $s_i = S(\beta_i)$ of the secret $r = S(0)$, which opens the masked secret $x = r + \rho$. Each new holder then subtracts its share of the mask: $s'_k = x - B(\beta'_k)$.

```move
struct Session {
    caller, original_session, previous_session, expected_usage, note,  // as in dkr
    current_nodes: vector<address>, current_threshold: u64,             // old committee (n, t)
    new_nodes: vector<address>,     new_threshold: u64,                 // new committee (n', t'), derived
    state_code: u8,
    vss_sessions: vector<address>,          // [j] = dual pq_vss dealt by current_nodes[j]
    q_rho: vector<u64>,                     // every successful dual session (indices into vss_sessions),
                                            //   ascending; empty until frozen, then >= n - f entries
    new_holder_digests: vector<vector<u8>>, // [k] = digest posted by new_nodes[k] (empty = not yet)
    agreed_digest: vector<u8>,              // empty until DONE
    epoch_change: address,                  // the transition attempt's epoch-change id (§9.5)
    old_keys: vector<Option<address>>,      // pins of current_nodes from the attempt's key set
    new_keys: vector<Option<address>>,      // pins of new_nodes
    vss_start_micros: u64,                  // start of the dealing phase (§9.3); 0 before
}
```

```
   ┌──────────────────────────┐
   │ STATE__START_VSSS (0)    │ ← new_session(previous_session, new_nodes, key_set)
   └──────┬───────────────────┘
          │ touch(), one call per old node j:
          │   pq_vss::new_dual_session_with_pins(dealer = current_nodes[j],
          │       old = current_nodes, new = new_nodes, old_keys ++ new_keys)
          │   last touch: vss_start_micros := now
          ▼
   ┌──────────────────────────┐
   │ STATE__VSS_IN_PROGRESS(1)│  dealing phase, at most DEALING_PHASE_MICROS (§9.3)
   └──────┬───────────────────┘
          │ touch(), pq_vss::dealing_phase_result over the n dual sessions:
          │   ≥ n − f succeeded and (none open, or the deadline passed):
          │     q_rho := every successful session, ascending
          │     pq_vss::cancel every session still open (no-op on finished ones)
          │     emit MaskDealersFrozen { q_rho }
          │   < n − f can still succeed, or deadline passed with < n − f → FAIL (open ones cancelled)
          │ cancel() (creator, i.e. epoch_change on FAILED) → FAIL, open sessions cancelled
          ▼
   ┌──────────────────────────┐
   │ STATE__AWAIT_DIGESTS (4) │
   └──────┬───────────────────┘
          │ on_new_holder_digest(new_holder, digest): once per new holder, 32 bytes
          │   t' + f' new holders posted the same digest → agreed_digest := digest
          │   no digest can reach t' + f' any more        → FAIL
          ▼
   ┌──────────────────────────┐        ┌──────────────────────────┐
   │ STATE__DONE (2)          │        │ STATE__FAIL (3)          │
   └──────────────────────────┘        └──────────────────────────┘
```

DONE and FAIL keep the codes they have in `dkg`, `dkr` and `pq_dkg`; AWAIT_DIGESTS is numbered after them. `result()` returns `(vss_sessions, q_rho, agreed_digest)`. `q_rho()` is a view that is readable as soon as $Q_\rho$ is frozen. There is no Lagrange set, no Q' and no chain randomness.

**Worker behavior.**

1. *Old holder $j$, as dealer.* Deal the dual session `vss_sessions[j]`: sample $a_j$, $b_j$ with $a_j(0) = b_j(0) = \rho_j$ uniform, all from the dealing seed KDF(`dkr_seed`, session address). `dkr_seed` is a separate random seed per attempt, persisted (before the first dual dealing is committed) under the DKR's *old* epoch change (the `epoch_change` of `previous_session`, which $s_j$ is stored under), so $a_j$, $b_j$ become unrecoverable no later than $s_j$, or as soon as the attempt FAILS. An old holder that does not hold $s_j$ does not deal. Commit (commitments, ct digests and `z_hash`), serve every position its opening plus $z$ when it is pulled (§9.6), and on complaint upload $z$ and reveal, as in §9.2.
2. *Every holder, as recipient.* For each dual session, pull each position's ciphertext from the dealer (§9.6), check $z$ against `z_hash`, verify the opening for each position you hold, persist it, and ACK each position with `on_share_holder_ack_at`. A received $a_j(\beta_i)$ is stored under the old epoch change, named after the attempt (erased with $s_i$, or when the attempt FAILS); a received $b_j(\beta'_k)$ under the attempt's epoch change. A position with no key receives nothing and uses the public reveal.
3. *Old holder $i$, after $Q_\rho$ is frozen.* Compute $\rho_i = \sum_{j \in Q_\rho} a_j(\beta_i)$ and add it to the share: $y_i = s_i + \rho_i$. Serve $y_i$ off chain to every new holder that pulls it (§9.6), X-Wing-encrypted to the recipient's key in the attempt's key set and signed with the sender's account key (wire-formats §11.8), until $s_i$ is erased. **Erase $\rho_i$ together with $s_i$.**
   **Withholding rule: old holder $i$ serves $y_i$ only if position $i$ ACKed at least $f + 1$ of the $Q_\rho$ sessions** (`share_holder_acks[i]` in the old segment); otherwise it withholds $y_i$ and counts as one of the tolerated faults. Reason: at most $f$ dealers are faulty, so among $f + 1$ ACKed sessions at least one has an honest dealer $j$. $j$ never reveals an ACKed position (`pq_vss` rejects that), so $a_j(\beta_i)$ is known only to $j$ and $i$, $\rho_i$ has a uniform term the adversary does not know, and $y_i$ hides $s_i$. Any rule that looks only at reveals is not enough: a faulty dealer can keep its own share away from an honest holder and reveal it (§9.1), and an earlier rule ("withhold if revealed in any $Q_\rho$ session") let one such dealer, in $Q_\rho$ with $|Q_\rho| = t$, push honest openings below $t + f$ and stall every retry. Under synchrony an honest old holder ACKs every honest dealer's session, and $Q_\rho$ holds at least $n - 2f \ge f + 1$ of them, so honest old holders always serve.
4. *New holder $k$.* Pull $y_i$ from every old holder (§9.6), then RS-decode the unique degree-$(t-1)$ polynomial $\Delta$ that agrees with at least $t + f$ of the received $y_i$. Set $x = \Delta(0)$, which is $r + \rho$, and subtract the share of the mask: $s'_k = x - \sum_{j \in Q_\rho} b_j(\beta'_k)$. Persist $s'_k$ (under the DKR's `epoch_change`), erase $x$ and the $b_j(\beta'_k)$, then call `on_new_holder_digest` with the opening digest $d_k$ = SHA3-256(`ACE-PQPRF-v1/DKR-X` ‖ dkr session as 32 raw bytes ‖ module-element body of $x$). The body is 551,232 bytes of NTT-domain values with no header and no length prefixes. **`worker-components/pilvi/SPEC.md` §10.5 (`pilvi::opening_digest`) is normative.** The chain only compares these opaque 32-byte digests and never computes one (wire-formats §11.6). A new holder with no key in the attempt's key set receives no openings and sits this DKR out (it gets a share at the next one).
5. *Anyone.* `touch` the session.

**What DONE certifies.** At least $t'$ honest new holders decoded the same $x$, so the honest new shares are mutually consistent shares on $S' = x - B$, with $B = \sum_{j \in Q_\rho} b_j$, whose constant term is $x - \rho = r$. $Q_\rho$ has at least $n - f \ge 2f + 1$ dealers, so it contains at least $f + 1$ honest ones. With $n' \ge 3f' + 1$, the honest new holders alone reach the $t' + f'$ quorum.

**What the chain does not check.** The chain never sees $y_i$, $x$ or any share. Wrong or missing $y_i$ are absorbed by RS decoding: liveness needs at least $t + f$ old holders that serve a correct $y_i$. Under synchrony all $n - f \ge t + f$ honest old holders do (step 3), however the faulty dealers and holders behave; a faulty dealer can make the phase run to its deadline, but not stall the DKR.

**Open proof obligations.** Mask-and-open rests on these arguments, which are not yet written up as proofs:
- **Π_LA over the dual code.** Π_LA is published for Shamir (and packed Shamir) sharings. Running it over the joint code of the two sharings is a routine generalization, but it must be written down. The proof must show that if the honest recipients' values do not come from one codeword, a random challenge lets $z$ pass with probability at most about $2^{-256}$ per NTT slot, with 256-bit (not full $\mathbb{Z}_q$) challenge scalars. It needs at least $t$ honest old and $t'$ honest new positions. DKR correctness rests on this step.
- **Privacy of the public $\Delta = S + A$.** The adversary can learn the whole polynomial $\Delta$, not just $t - 1$ points of it. Its constant term $x = r + \rho$ is independent of $r$ because $\rho$ is uniform and unknown. A simulation proof must show that the whole of $\Delta$ reveals nothing about $r$, including under mobile corruption across the two epochs, given that $\rho_i$ is erased together with $s_i$.
- **Reveal cap.** The rule that at most $f$ openings per committee become public is safe only because every non-ACKer counts toward the cap, faulty or not (§9.1). The proofs must state this assumption.
- **Withholding rule and synchrony.** The privacy of $y_i$ rests on step 3: $i$ ACKed at least $f + 1$ sessions of $Q_\rho$, so at least one honest dealer's $a_j(\beta_i)$ stays hidden. Liveness rests on the network model at the top of §9: honest old holders ACK every honest dealer's session within the window and the dealing phase is long enough for every honest dealer to finish, so $Q_\rho$ holds every honest dealer. An honest node that misses the window is counted toward $f$. The proofs must state this model; the $n - f$ check of §9.3 detects only some violations of it.

Two further questions apply to PQ secrets in general and are also open. Pilvi's security proof assumes a trusted dealer, so a key generated by `pq_dkg` needs its own argument. And there is no known result on security when one root key has two sharings across epochs with rounded partials published under both.

**Adaptive corruption.**
- *Within one committee and epoch: covered by the parameters.* A reduction can guess the corrupted set up front; it is right with probability $1/\binom{n}{f}$, so an adaptive adversary's advantage is at most $\binom{n}{f}$ times the static one. Only the LWE step pays this factor: the statistical term (the rounding swap of Pilvi Thm 6) bounds a bad event that does not depend on who is corrupted, so $q$, $p$ and the noise are unchanged. The module rank is sized for it: the static lattice target is $128 + \log_2 \binom{20}{6} \approx 143.2$ bits (worst case over $n \le 20$, $f = \lfloor (n-1)/3 \rfloor$), met by rank 53 (145.6 bits); rank 54 (148.5 bits) adds one rank of margin (pilvi SPEC.md §1). This is an argument, not yet a written proof.
- *Open: the DKR window.* While a resharing runs, two committees hold shares of the same $r$. Naive guessing over both corrupted sets would cost $\binom{n}{f}\binom{n'}{f'}$, about 30 bits at $n = n' = 20$, which the parameters do not absorb.
- *Open: across epochs.* Adaptive (mobile) corruption across epochs needs its own argument, together with the privacy of $\Delta$ above.

### 9.5 Per-epoch worker keys, AWAIT_KEYS, epoch-change ids and FAILED

**Each worker has exactly one X-Wing key per epoch** (`pq_share_key`). There is no separate request key and no V2 key in `worker_config`.

- **Epoch-change id.** Every epoch-change attempt is an `epoch_change` session object, and the address of that object is the attempt's epoch-change id. Keys, key sets, shares, seeds and PQ requests name the attempt by this address. A retry after a FAILED attempt is a new session, so it has a new id and registers new keys; the id is not the epoch number. In the views below `@0x0` means "none" (no object has that address).
- **Bootstrap key.** Proposal validation requires every node of a PQ committee to have some `pq_share_key` (§7.3), also before any PQ epoch change exists. A node with no key registers one for the reserved id `@0x0`. That key is not tied to any attempt: no session has address 0x0, so it is never pinned in a key set and never protected from pruning. The worker erases its seed once the network has a current or previous PQ epoch change.
- **AWAIT_KEYS** (first state of a transition with a PQ secret, §6.2). The nodes that must register are `epoch_change::pq_needs_key`: `nxt_nodes`, plus `cur_nodes` only if a PQ secret is reshared (a DKG-only transition needs no old-committee keys). When such a node sees the attempt (the running epoch change of `network::state_view_v1_bcs()`, with `epoch_change_requires_pq_keys` set and `epoch_change_failed` not), its maintainer samples a fresh 32-byte `epoch_seed`, persists it in its state store, and registers `keygen_from_seed(KDF(epoch_seed, "xwing-epoch-dk"))` for exactly the attempt's epoch-change id (store before chain, so a crash in between re-registers the same seed). `pq_share_key` accepts each (worker, epoch change) pair once (`E_ALREADY_REGISTERED`). The epoch change proceeds once every required node has a key for the attempt, or at `KEY_WAIT_DEADLINE_MICROS` = 600 s once at least $n' - f'$ of the new committee (and, if a PQ secret is reshared, $n - f$ of the old) have one ($f = \lfloor (n-1)/3 \rfloor$). Below that at the deadline the attempt FAILS. BLS-only transitions skip AWAIT_KEYS.
- **Key set.** When AWAIT_KEYS ends, the chain records the keys registered at that moment as the attempt's key set (`Attempt.key_set` = `pq_vss::key_set_snapshot(<session address>, holders)`, view `key_set_of`): for each holder, whether it has a key for this epoch change. Every PQ sub-session of the attempt pins exactly those keys (§9.1); keys registered later are ignored; a node without a key in the set has no key in every sub-session (no ciphertext, its share is revealed, counting toward $f$). Success still needs every position ACKed or revealed.
- **After DONE.** `network::touch` records the successful attempt in `PqEpochChanges { current, previous }` at the service account: `current` = the finished session's address (`@0x0` if the transition involved no PQ secret), `previous` = the old `current`. `network::state_view_v1_bcs()` shows both (`pq_current_epoch_change`, `pq_previous_epoch_change`) together with the running epoch change and whether it requires PQ keys and has FAILED (§7.4). Each worker's key for `current` is its request-envelope key for the whole epoch (clients look up that key, not the worker's latest one). The maintainer passes this key's decryption key (and the previous epoch change's, during the buffer window) to its handlers in the `/secrets` snapshot (wire-formats §11.9). The transition out of the epoch does not use this key: every node registers its next key first.
- **Key retention.** `pq_share_key` keeps each worker's keys in registration order, at most 4: when a registration goes over, it prunes the oldest key whose epoch change is not protected. The newest key is never pruned, and if every older key is protected all are kept, so a worker may briefly hold more than 4. The protected set is the network's current, previous and pending epoch change (`ProtectedEpochChanges` at `@ace`, view `protected_epoch_changes()`; `@0x0` is never in it). `network` writes it through the `RetentionGuard` capability it keeps in `PqRetentionGuard` at `@ace`: (current, previous, the new session) when an attempt starts, (current, previous) at DONE and at FAILED. So the active key, the previous one and the running attempt's key are never pruned; keys of failed attempts and the bootstrap key may be. The capability exists because `pq_share_key` is in a package that `network` depends on and cannot read `network`'s state, so `network` pushes the set. The resource and the capability live at `@ace`, which takes `@ace`'s signer: `start_initial_epoch_v1` creates them, and a network upgraded from an earlier release calls `network::init_pq_retention_guard` once (§7.3).
- **FAILED** (§6.2). `network` stays in the old epoch (old committee, old shares, old secrets; new secrets of the attempt are not created), records nothing (the attempt is no longer pending, so its keys lose protection), drops the triggering proposal, and allows a new attempt (a new session, so a new epoch-change id). Until `network::touch` rolls back, `state_view_v1_bcs()` still shows the attempt as the running epoch change, with `epoch_change_failed` set; afterwards it does not show it at all.
- **Seeds and erasure.** A DKG dealing derives from `KDF(epoch_seed, vss_session)`, a DKR dual dealing from `KDF(dkr_seed, vss_session)` (§9.4). The maintainer stores every share and scratch value under an epoch-change id: a DKG/DKR output share, received $f_j(\beta_k)$ / $b_j(\beta'_k)$, openings and the epoch seed under the attempt's id; a DKR old share under the old epoch change, and with it, named after the attempt, the received old-segment values $a_j(\beta_i)$ and the `dkr_seed`. For each epoch change it holds material of, the maintainer decides locally from one `network::state_view_v1_bcs()` snapshot (`retention::needed`, `worker-components/network-node/src/pq/retention.rs`):
  - `pq_current_epoch_change`: kept.
  - the running epoch change: kept unless `epoch_change_failed`.
  - `pq_previous_epoch_change`: kept for a 30-second buffer window (the v5 eviction delay) after the node first sees the (current, previous) pair, then erased.
  - the bootstrap id `@0x0`: kept while current and previous are both `@0x0`, then erased.
  - anything else, i.e. not shown (a FAILED attempt after the rollback, an epoch change older than previous): erased.

  **Stale snapshots.** An epoch change's life is one-way: running → FAILED (final), or running → DONE → current → previous → not shown. A snapshot therefore decides correctly about an epoch change if it is not older than the snapshot in which the node first saw it. Reads may be served by different fullnodes, so a later read can return an older snapshot. Each view response carries its ledger version (`X-Aptos-Ledger-Version`), and the node uses it twice:
  - Before it stores anything for an epoch change (the running attempt it takes part in, or the current one it holds a share of), it persists the ledger version of the snapshot that showed it, in the state store next to that material (`v1/ec/<ec>/ledger-version`, written once). It erases the epoch change only on a snapshot whose ledger version is at least the stored one; an older snapshot keeps it, and so does a failed read of the stored version. This holds across restarts.
  - It never acts on a snapshot older than the newest one it has already used: it skips it and logs. This guard is per process.
  - A response without a usable ledger version cannot be ordered: the node uses the snapshot, but erases nothing on it and records no version from it.

  Material stored without a ledger version is decided by any snapshot the second check lets through; the version is stored on the first snapshot that shows its epoch change as running or current for this node.

  So a stale read cannot erase what is still needed. A snapshot at least as new as the stored version shows the attempt the node takes part in as running (kept), FAILED (final), current (kept) or previous (buffer window), or no longer shows it because it was rolled back or is older than previous. So $A(\beta_i)$ and the dealer's seed die with $s_i$, and old shares are never erased before DONE. New holders erase $x$ and $b_j(\beta'_k)$ as soon as $s'_k$ is persisted. **A FAILED attempt's material is erased as soon as the node sees it FAILED**: its epoch seed, `dkr_seed`, received $a_j(\beta_i)$ / $b_j(\beta'_k)$ / $f_j(\beta_k)$, received openings and any share assembled in it; $\rho_i$, $\Delta(0)$ and $x$ never leave memory. Old shares are untouched.
- **Lost seed.** A node whose registered key for the running attempt has no seed in its store cannot replace it within the attempt (`pq_share_key` registers a (worker, epoch change) pair once); it does not ACK, its positions are revealed, and it sits out until the next attempt, where it registers a key from a new seed. A node that lost its old share sits out the DKR as an old holder (it does not deal and sends no masked opening) and gets a new share as a new holder.
- **v5 workers.** `epoch-change-cur` / `epoch-change-nxt` start v5 `dkr-src` / `dkr-dst` / `dkg-worker` only on v5 `dkr` / `dkg` sessions (never on `pq_dkr` / `pq_dkg`), exit when the epoch change is DONE or FAILED, and `network-node` stops them when a different epoch-change session is running.

### 9.6 Off-chain delivery: recipients pull

Nothing PQ is pushed: the party that is missing something asks for it and drives the retries, and nodes accept no unsolicited large uploads. Every node serves one route at its registered `worker_config` endpoint, `POST /pq/v1/fetch` (wire-formats §11.8). In handler/maintainer deployments the handlers forward it to the maintainer, which holds the seeds and shares.

| What | Who asks, when | Who answers, until | Served only to |
|---|---|---|---|
| `ct_{j,p}` (opening and $z$ inside, §9.1) | The holder of position $p$, once the session is in RECIPIENT_ACK (the commitment is on chain), with backoff until it stored it or the session left RECIPIENT_ACK | Dealer $j$, while the session is in RECIPIENT_ACK or DEALER_REVEAL. It stores nothing extra: after a restart it regenerates byte-identical ciphertexts from its dealing seed (derandomized X-Wing), so they still match the on-chain `ct_digests` | The holder of position $p$ |
| Masked opening $y_i$ (§9.4 step 3) | Every new holder $k$, from every old holder, once $Q_\rho$ is frozen, with backoff until $s'_k$ is assembled | Old holder $i$, while it still has $s_i$ (it stops when GC erases the old share). A withheld $y_i$ (position $i$ ACKed fewer than $f + 1$ of the $Q_\rho$ sessions) is answered "never" | New holder $k$, encrypted to its key in the key set |

- **Requests** are signed by the requester's account key over (session, requester position, H(request)) and name the responder. The responder checks the signature against the requester's on-chain authentication key, then that the requester holds that position in the session: `share_holders[p]` for a dealing, `new_nodes[k]` for an opening. A request for another responder is refused. Responses are useless to anyone else (encrypted to the requester, and checked against on-chain digests or signed by the old holder), so the signature only limits who can make a node spend bandwidth.
- **Limits.** The responder rate-limits per requester (token bucket, default 120 at once, 4 per second) and bounds concurrent serving (default 8, then "busy"); request bodies are capped at 1 KiB and the requester reads at most 4 MiB of response. The requester pulls from all its dealers (or old holders) at once but keeps at most one pull outstanding per peer (`PqConfig::max_pulls_per_peer`), so a responder sees at most $n - 1$ concurrent pulls, and a peer that does not answer holds up only the pulls from itself.
- **Recipient side.** A pulled item is verified exactly as before (ciphertext digest against the chain, X-Wing decryption, Π_LA against the commitments and `z_hash`; for an opening, the old holder's signature and positions) and **stored before the on-chain ACK**. Retries back off exponentially (1 s to 30 s); an answer "never" (HTTP 410) stops the retries for that item. After a restart a node simply pulls what its store is missing.
- **Liveness.** As with push, every node needs an endpoint reachable by the other committee members. A node that cannot be reached as a dealer gets no ACKs and takes the reveal path; one that cannot be reached as an old holder counts as one of the $f$ missing openings.
