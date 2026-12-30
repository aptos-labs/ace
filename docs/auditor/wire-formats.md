# ACE Wire Formats

Byte-level reference for every format the network reads or writes: PKE keys and ciphertexts, the request envelope and `PqPrfRequestPayload`, the core's views, `Handoff`, `EpochSpec`, `StateView`, and the PQ session and message formats. Every Rust type below is BCS-serialized through serde (derived, except `WorkerRequest`, whose hand-written impls produce the same layout), every Move type is BCS-encoded with `std::bcs` or decoded with `aptos_std::bcs_stream`, and the TS SDK mirrors both; this document restates those derivations.

Protocol context: [`protocols.md`](./protocols.md). Cryptographic operations: [`cryptography/`](./cryptography/). Terms: [`glossary.md`](./glossary.md).

---

## 1. BCS primer

| Type | BCS encoding |
|------|-------------|
| `bool` | 1 byte (`0x00` / `0x01`) |
| `u8` | 1 raw byte |
| `u64` | 8 little-endian bytes |
| `address` / `[u8; 32]` | 32 raw bytes (no length prefix) |
| `vector<u8>` / `Vec<u8>` | `ULEB128(len) ‖ raw bytes` |
| `vector<T>` | `ULEB128(len) ‖ (T encoded len times)` |
| `String` | `ULEB128(len) ‖ UTF-8 bytes` |
| `Option<T>` | `0x00` (none) or `0x01 ‖ T` |
| `enum E` | `ULEB128(variant index) ‖ variant fields` |
| `struct S { a, b, c }` | `a ‖ b ‖ c` (declaration order) |

ULEB128 of 0..127 is one byte. `‖` is concatenation. Domain strings are ASCII without a terminator.

> **Audit hook.** Reordering a field or changing its type changes the format. The cross-implementation tests of §7 (Move ↔ Rust ↔ TS) catch drift.

---

## 2. PKE formats

Defined in `worker-components/vss-common/src/pke.rs`, mirrored in `ts-sdk/src/pke/index.ts` and `contracts/pke/sources/pke.move`.

### 2.1 `pke::EncryptionKey`

```rust
enum EncryptionKey {
    ElGamalOtpRistretto255(ElGamalOtpRistretto255EncKey),    // tag 0
    HpkeX25519ChaCha20Poly1305(HpkeEncryptionKey),           // tag 1
    XWing(XWingEncryptionKey),                               // tag 2
}

struct ElGamalOtpRistretto255EncKey { enc_base: Vec<u8>, public_point: Vec<u8> }
struct HpkeEncryptionKey { pk: Vec<u8> }
struct XWingEncryptionKey { pk: Vec<u8> }  // 1216 B = pk_M || pk_X
```

| Variant | Wire bytes (total) |
|---------|---------------------|
| ElGamalOtpRistretto255 | `00 \| 20 \| 32B enc_base \| 20 \| 32B public_point` = **67 B** |
| HpkeX25519ChaCha20Poly1305 | `01 \| 20 \| 32B pk` = **34 B** |
| XWing | `02 \| c0 09 \| 1216B pk` = **1219 B** |

`20` = ULEB128(32), `c0 09` = ULEB128(1216). Every decoder (Move, Rust, TS) rejects any other length for scheme 2; Rust and TS also run the ML-KEM-768 encapsulation-key check.

### 2.2 `pke::Ciphertext`

```rust
enum Ciphertext {
    ElGamalOtpRistretto255(ElGamalOtpRistretto255Ciphertext),  // tag 0
    HpkeX25519ChaCha20Poly1305(HpkeCiphertext),                // tag 1
    XWing(XWingCiphertext),                                    // tag 2
}

struct ElGamalOtpRistretto255Ciphertext { c0: Vec<u8>, c1: Vec<u8>, sym_ciph: Vec<u8>, mac: Vec<u8> }
struct HpkeCiphertext { enc: Vec<u8>, aead_ct: Vec<u8> }
struct XWingCiphertext {
    kem_ct: Vec<u8>,   // 1120 B = ct_M(1088) || ct_X(32)
    aead_ct: Vec<u8>,  // ChaCha20-Poly1305 ct || 16 B tag
}
```

| Variant | Wire bytes |
|---------|------------|
| ElGamalOtpRistretto255 | `00 \| 20 \| 32B c0 \| 20 \| 32B c1 \| ULEB(L) \| L B sym_ciph \| 20 \| 32B mac` |
| HpkeX25519ChaCha20Poly1305 | `01 \| 20 \| 32B enc \| ULEB(L) \| L B aead_ct` (aead_ct = ct ‖ 16B tag) |
| XWing | `02 \| e0 08 \| 1120B kem_ct \| ULEB(L) \| L B aead_ct` (L = \|pt\| + 16). Overhead = 1139 B + \|ULEB(L)\| |

### 2.3 `pke::DecryptionKey`

Never on the wire; the node derives its X-Wing epoch keys from the epoch seeds in its state store (§5.9), and tools show keys in hex:

| Scheme | Layout | Total |
|--------|--------|------:|
| ElGamalOtpRistretto255 | `00 \| 20 \| 32B enc_base \| 20 \| 32B priv_scalar` | **67 B** |
| HpkeX25519ChaCha20Poly1305 | `01 \| 20 \| 32B sk` | **34 B** |
| XWing | `02 \| 20 \| 32B sk` (X-Wing seed; expanded with SHAKE256) | **34 B** |

### 2.4 Accepted schemes and X-Wing notes

| Use | Accepted | Enforced by |
|---|---|---|
| A node's epoch key (`HolderInfo.pk`, §5.7) | X-Wing only | `epoch_change::register` (`0x10007`) |
| Request envelope (§3.1) | X-Wing only | the node (400) |
| `response_enc_key` (§3.3) | X-Wing only | the node (400) |
| Point-to-point PQ messages (§5.8) | X-Wing only | the node |

Schemes 0 and 1 are in the `pke` package and the libraries; the SDK uses them (HPKE, scheme 1, by default) for flows served by release-v5 networks.

- **Tag.** The scheme byte equals the BCS enum variant index in Move, Rust and TS. Variants are append-only.
- **Cryptography** (KEM, KDF label, AEAD, derandomization): [`cryptography/pke.md`](./cryptography/pke.md) §2. KDF `info` = ASCII `ACE/PKE/XWING-HKDF-SHA256-CHACHA20POLY1305/v1`.
- **Fixtures.** `test-fixtures/xwing-kem-draft-vectors.json` (draft-11 KATs) and `test-fixtures/xwing-pke-cross-impl.json` (Rust/TS/Move goldens; inner bytes, without the scheme byte).

---

## 3. Worker request

Defined in `worker-components/network-node/src/verify/`, mirrored in `ts-sdk/src/pq-prf-for-aptos/` and `ts-sdk/src/_internal/common.ts`.

ACE does not authenticate the requester. The request carries an opaque `proof`; the app's Aptos view `on_ace_prf_request` alone decides whether it is served (§3.4).

### 3.1 Outer envelope

`POST /` at the node's endpoint. The body is the **hex string** of

```rust
struct PqEnvelope {
    epoch: u64,          // the epoch number the request is for, in the clear
    ct: pke::Ciphertext, // must be X-Wing (scheme 2)
}
```

in BCS (`epoch` as 8 bytes little endian, then the ciphertext). `ct` is the request encrypted to the node's epoch key for epoch change $E$, the one that set up epoch `epoch` (§5.7), with associated data `ad_req = "ACE-PQPRF-v1/request" ‖ E` (20 + 32 = 52 B). The epoch number is what a client knows (`StateView.epoch`) and lets the node find its key without trying any: it maps the epoch to $E$ with its state store's epoch index (§5.9). A failed attempt of the same epoch number never serves requests, so one epoch number names one key per node. The plaintext is BCS of:

```rust
enum WorkerRequest {
    // 0 DecryptionBasicFlow, 1 DecryptionCustomFlow, 2 ThresholdVrf, 3 Reconstruction:
    //   SDK flows served by release-v5 networks; this network's node rejects them
    PqPrf(PqPrfRequestPayload),   // variant 4
}
```

| Body | Node answer |
|---|---|
| Not hex, or not a `PqEnvelope` | 400 |
| Ciphertext of scheme 0 or 1 | 400, body: this node serves post-quantum requests only |
| The node serves no epoch `epoch` (no index entry, or no seed) | 503, body says it holds no epoch key for that epoch |
| X-Wing, but it does not open with the node's key for `epoch` | 400 |
| Opens, but the plaintext is variant 0–3 | 400, body names the variant |
| Opens, variant 4 | §3.5 |

### 3.2 `ContractId`

```rust
enum ContractId {
    Aptos(AptosContractId),    // tag 0
    Solana(SolanaContractId),  // tag 1
}
struct AptosContractId { chain_id: u8, module_addr: [u8; 32], module_name: String }
struct SolanaContractId { known_chain_name: String, program_id: Vec<u8> }
```

| Variant | Wire bytes |
|---------|------------|
| Aptos | `00 \| 1B chain_id \| 32B module_addr \| ULEB(\|module_name\|) \| UTF-8` |
| Solana | `01 \| ULEB(\|known_chain_name\|) \| UTF-8 \| ULEB(32) \| 32B program_id` |

A PQ PRF request must name an Aptos contract (400 otherwise). The node calls the contract's view on the chain given by `chain_id`.

### 3.3 `PqPrfRequestPayload` (variant 4)

```rust
struct PqPrfRequestPayload {
    keypair_id:       [u8; 32],             // the secret (address of its pq_dkg session)
    epoch_change:     [u8; 32],             // E: StateView.epoch_change (§4.5); ≠ 0x0
    contract_id:      ContractId,           // must be Aptos (§3.2)
    label:            Vec<u8>,
    response_enc_key: pke::EncryptionKey,   // must be X-Wing; fresh per derivation session
    proof:            Vec<u8>,              // opaque to ACE; passed to the app's hook (§3.4)
}
```

Wire layout: `04 | 32B keypair_id | 32B epoch_change | ContractId | ULEB | label | 02 c0 09 1216B pk | ULEB | proof`.

**Envelope** (one per node $k$ of the committee):

```
ek_k    = StateView.nodes[k].epoch_key                 // BCS pke::EncryptionKey, X-Wing (1219 B)
ad_req  = "ACE-PQPRF-v1/request" ‖ E                   // 52 B
ct_req  = X-Wing PKE encrypt(ek_k, BCS(WorkerRequest::PqPrf(payload)), ad_req)   // randomized
body    = hex( BCS(pke::Ciphertext::XWing(ct_req)) )
```

**Derivation input `x`.** Not a field: both sides compute it from the payload, so the node never takes `x` or `y` from the client.

```
x = BCS(String "ACE-PQPRF-v1/input") ‖ keypair_id ‖ BCS(contract_id) ‖ BCS(label)
```

`BCS("ACE-PQPRF-v1/input")` is `12 ‖ 18 ASCII bytes`. `x` names the secret, the app and the label, and nothing else: the output does not depend on who asks, on the response key or on the proof. Separating users is the app's job; it puts what it needs (a user id, an object id) in the label and checks it in the hook.

### 3.4 The app's hook

```move
#[view]
public fun on_ace_prf_request(label: vector<u8>, response_enc_key: vector<u8>, proof: vector<u8>): bool
```

At `<module_addr>::<module_name>` of the payload's `contract_id`. The node calls it as a view function through its RPC for `chain_id` (the RPC client's 30 s request timeout bounds the call) and serves the request only if it returns exactly `true`; anything else, an abort or a failed call is 403. The arguments, each a `0x`-hex `vector<u8>`:

| Argument | Bytes |
|---|---|
| `label` | `payload.label` |
| `response_enc_key` | `BCS(payload.response_enc_key)`: `02 c0 09 ‖ 1216 B` (1219 B) |
| `proof` | `payload.proof` |

> **The hook must bind `response_enc_key`.** A node sees every request it serves, proof included. If the hook accepts a proof regardless of `response_enc_key`, a node that saw a request can send the same `label` and `proof` to the other nodes with a response key of its own, decrypt their partials and compute the output. ACE cannot detect that: the request is well formed and the hook says yes. The proof must therefore cover the response key, for example a signature or a zero-knowledge proof over `(label, response_enc_key)`. The SDK exposes the key for this (`DerivationSession.getResponseEncKey()`). The example app `scenarios/prf-label-keys` checks an Ed25519 signature over `BCS(label) ‖ response_enc_key` by a key the app stores for the label; `examples/private-notes-aptos` checks the signature of the account named in the label over a domain tag, its own address, `BCS(label)` and `response_enc_key`.

The proof is the app's format; ACE neither parses it nor limits its size beyond the request body cap (1 MiB of hex).

### 3.5 Node processing and response

Source: `worker-components/network-node/src/http_server/` (`request/parse.rs`, `flows/pq_prf.rs`) and `verify/`. Math and the partial format are frozen in `worker-components/pilvi/SPEC.md` §2–§5.

1. **Open.** $E'$ = the epoch change the node's epoch index lists for `envelope.epoch`; none, or no seed for it: 503. Decrypt `ct` with the key of $E'$ and `ad_req` of $E'$; it does not open: 400. The plaintext must be variant 4 and `payload.epoch_change = E'` (else 400).
2. **Preflight.** This node's share of `(keypair_id, E')`; none: 404 (body: the node sits out of this secret until the next resharing; see [`../operators/state-store.md`](../operators/state-store.md#what-happens-on-state-loss)). The secret's usage mask must contain 16 (`USAGE__PILVI_DPRF_13824_Q318`), `response_enc_key` must be X-Wing and `contract_id` Aptos (else 400).
3. **Check.** The app's hook (§3.4) returns `true`. Otherwise 403.
4. **Evaluate.** `y = H(x)` (SPEC.md §2), `c_i = ParEval(s_i, y)` (SPEC.md §3.1), `P` = the partial's wire bytes (SPEC.md §4: `01 02 i ‖ 3040 B`, 3043 B), `i` = the node's committee slot.
5. **Respond.**

```
ad_resp = "ACE-PQPRF-v1/response" ‖ SHA3-256(BCS(payload))   // 21 + 32 = 53 B
ct_resp = X-Wing PKE encrypt(response_enc_key, P, ad_resp)     // randomized
body    = hex( BCS(pke::Ciphertext::XWing(ct_resp)) )          // 02 e0 08 | 1120 B | f3 17 | 3059 B: 4184 B, 8368 hex chars
```

`ad_resp` ties a response to the exact request (epoch change, `x`, response key and proof), so a partial from another request or another epoch change cannot be mixed in.

| Status | Meaning |
|---|---|
| 200 | `body` above |
| 400 | malformed, not X-Wing, does not open, wrong variant, epoch-change mismatch, wrong key scheme, usage, non-Aptos contract |
| 403 | the app's hook did not return `true` (or the call failed) |
| 404 | no share (text body) |
| 429 | too many requests in flight (`--max-concurrent`) |
| 503 | the node holds no key for the epoch (text body), or the state store cannot be read |
| 500 | local failure |

Fixture: `test-fixtures/pq-prf-wire-v1.json` (a deterministic request and responses, checked by Rust and TS).

### 3.6 Client

`ts-sdk/src/pq-prf-for-aptos`:

- `n = |nodes|` (4 ≤ n ≤ 20), `f = ⌊(n−1)/3⌋`, `t = f+1` ([`protocols.md`](./protocols.md) §3.5).
- A response from `nodes[k]` counts only if it decrypts under `ad_resp`, parses as a partial (SPEC.md §4) and its header slot is `k`.
- Output `V` by robust decoding (SPEC.md §5: some set of ≥ `t+f` responders whose **every** t-subset reconstructs to `V`), then `out = SHA3-256("ACE-PQPRF-v1/KDF" ‖ V ‖ x)` (SPEC.md §3.5). No such set: error, never a value.

---

## 4. Core and version state

### 4.1 Core views

Module `ace_core::core` at the core address $C$ ([`protocols.md`](./protocols.md) §2.1). Results as the Aptos view API returns them (JSON):

| View | Move type | JSON | Before `initialize` |
|---|---|---|---|
| `current()` | `address` | `"0x…"` (64 hex) | aborts `0x30004` |
| `handoff()` | `vector<u8>` | `"0x…"`: BCS `Handoff` (§4.4) | aborts `0x30004` |
| `initialized()` | `bool` | `true` / `false` | `false` |

Event `VersionChanged { previous: address, current: address }` on every `initialize` (`previous = 0x0`) and `update`.

Version views used by readers: `X::network::state_view_bcs()` → `vector<u8>` (BCS `StateView`, §4.5), `X::network::is_active()` → `bool`, `X::network::deployer()` → `address`.

### 4.2 `Secret` and `SecretRequest`

Module `ace::secret_usage`.

```move
struct SecretRequest { expected_usage: u64, note: String }
struct Secret { keypair_id: address, session: address, expected_usage: u64, note: String }
```

| Type | Wire bytes |
|---|---|
| `SecretRequest` | `8B expected_usage \| ULEB \| note` |
| `Secret` | `32B keypair_id \| 32B session \| 8B expected_usage \| ULEB \| note` |

- `keypair_id`: the `pq_dkg` session that created the secret; it never changes. `session`: the `pq_dkg` or `pq_dkr` session whose output the current holders store.
- `expected_usage`: a non-empty subset of the supported mask; today exactly `16` (`USAGE__PILVI_DPRF_13824_Q318`, primitive 4). Otherwise `0x10001`.
- `note`: free text, at most 256 bytes (`0x10003`).

### 4.3 `EpochSpec` (proposal content)

Module `ace::epoch_spec`; the `spec_bcs` argument of `network::new_proposal`.

```move
enum EpochSpec {
    V1 {                                        // variant 0, the only one this version accepts
        version: address,
        nodes: vector<address>,
        epoch_duration_secs: u64,
        secrets_to_retain: vector<address>,     // keypair ids
        new_secrets: vector<SecretRequest>,
    }
}
```

```
00                          variant V1
32B version                 @ace to stay, another version to switch to at DONE
ULEB(n) ‖ n × 32B           nodes
8B epoch_duration_secs
ULEB(r) ‖ r × 32B           secrets_to_retain
ULEB(s) ‖ s × SecretRequest new_secrets
```

Any other variant index or trailing bytes abort with `0x10001`; a truncated field aborts in `bcs_stream` (`0x20002`); an invalid `SecretRequest` aborts with the `secret_usage` code. Semantic checks are in [`protocols.md`](./protocols.md) §3.3. `ace proposal new` writes it from a TOML file (`cli/src/commands/proposal.ts`).

### 4.4 `Handoff`

Module `ace::handoff`; the bytes in `core::handoff()`.

```move
enum Handoff {
    V1 {                                        // variant 0
        epoch: u64,
        epoch_start_time_micros: u64,
        epoch_duration_micros: u64,
        nodes: vector<address>,
        endpoints: vector<Option<String>>,      // [i]: nodes[i]'s user endpoint (worker_config) when epoch_change reached DONE
        epoch_change: address,                  // 0x0: none
        epoch_keys: vector<Option<pke::EncryptionKey>>,   // [i]: nodes[i]'s key registered with epoch_change
        previous_epoch_change: address,         // 0x0: none
        secrets: vector<Secret>,
    }
}
```

```
00                                  variant V1
8B epoch ‖ 8B epoch_start_time_micros ‖ 8B epoch_duration_micros
ULEB(n) ‖ n × 32B                   nodes
ULEB(n) ‖ n × (00 | 01 ‖ ULEB ‖ UTF-8)   endpoints
32B epoch_change
ULEB(n) ‖ n × (00 | 01 ‖ 02 c0 09 ‖ 1216B)   epoch_keys (1220 B each when present)
32B previous_epoch_change
ULEB(m) ‖ m × Secret                secrets
```

The **genesis handoff** has `epoch = 0`, the operator's start time (clamped to the chain's time at activation), every `endpoints[i]` present (the operator's list), `epoch_change = previous_epoch_change = 0x0`, every `epoch_keys[i]` none, and no secrets. After genesis, keys come only from registrations with the epoch's epoch change (§5.7), and endpoints from each node's `worker_config` entry when that epoch change reached DONE: a node that did not register a key has no key, and a node with no `worker_config` entry has no endpoint. `network::activate` rejects a handoff whose vectors disagree in length, that has secrets but no epoch change, an epoch shorter than 30 s, a committee outside 4..20 or with duplicates, or duplicate keypair ids ([`protocols.md`](./protocols.md) §2.4).

### 4.5 `StateView`

Module `ace::network_view`; the bytes of `X::network::state_view_bcs()`. Decoded by `worker-components/network-node/src/state_view/view.rs` and `ts-sdk/src/network-view/state-view.ts`.

```move
struct StateView {
    version: address,                 // this version (X)
    successor: address,               // 0x0 while X runs the network
    epoch: u64,
    epoch_start_time_micros: u64,
    epoch_duration_micros: u64,
    nodes: vector<NodeView>,          // the committee, in order (slot i = nodes[i])
    secrets: vector<Secret>,
    epoch_change: address,            // the epoch change that set up the epoch (0x0: none)
    previous_epoch_change: address,   // 0x0: none
    proposals: vector<Option<ProposalView>>,   // [i]: nodes[i]'s proposal in this epoch
    epoch_change_info: Option<EpochChangeView>,
}
struct NodeView { addr: address, endpoint: Option<String>, epoch_key: Option<pke::EncryptionKey> }
struct ProposalView {
    epoch_spec: EpochSpec, description: String, target_epoch: u64, voting_session: address,
    votes: vector<bool>,              // [i]: nodes[i] voted for it
    voting_passed: bool,              // count(votes) ≥ n − f
}
struct EpochChangeView {
    triggering_proposal_idx: Option<u64>,   // none: scheduled resharing
    session_addr: address,                  // the attempt's epoch-change id
    nxt_nodes: vector<address>,
    next_version: address,                  // X to stay, else the version it hands over to at DONE
    failed: bool,                           // false in every view: the transaction that fails an attempt also rolls it back
}
```

```
StateView        32B version ‖ 32B successor ‖ 8B epoch ‖ 8B start ‖ 8B duration
                 ‖ ULEB(n) ‖ n × NodeView ‖ ULEB(m) ‖ m × Secret
                 ‖ 32B epoch_change ‖ 32B previous_epoch_change
                 ‖ ULEB(n) ‖ n × (00 | 01 ‖ ProposalView)
                 ‖ (00 | 01 ‖ EpochChangeView)
NodeView         32B addr ‖ (00 | 01 ‖ ULEB ‖ endpoint) ‖ (00 | 01 ‖ 02 c0 09 ‖ 1216B)
ProposalView     EpochSpec (§4.3) ‖ ULEB ‖ description ‖ 8B target_epoch ‖ 32B voting_session
                 ‖ ULEB(n) ‖ n × bool ‖ bool voting_passed
EpochChangeView  (00 | 01 ‖ 8B idx) ‖ 32B session_addr ‖ ULEB(n') ‖ n' × 32B
                 ‖ 32B next_version ‖ bool failed
```

`NodeView.endpoint` is the user endpoint the node had in `worker_config` when `epoch_change` reached DONE (at genesis, the handoff's), none if it had none. `NodeView.epoch_key` is what it registered with `epoch_change` (§5.7), none if it did not register or `epoch_change = 0x0`. While $X$ is not activated, readers build the same view from the handoff (§4.4): `version = X`, `successor = 0x0`, `nodes[i] = (nodes[i], endpoints[i], epoch_keys[i])`, no proposals, no epoch change running.

### 4.6 Request path: which reads feed which fields

| Request input | Source |
|---|---|
| Version $X$ | `C::core::current()` |
| Committee, slot $k$, $n$, $t$, $f$ | `StateView.nodes` (index = slot) |
| Endpoint of node $k$ | `nodes[k].endpoint` |
| Envelope key of node $k$ | `nodes[k].epoch_key` (none: the node is skipped) |
| `payload.epoch_change`, `ad_req` | `StateView.epoch_change` (must be ≠ `0x0`) |
| `payload.keypair_id` | the app's secret; must be some `secrets[j].keypair_id` with `expected_usage & 16 ≠ 0` |
| `contract_id`, `label` | the app |
| `response_enc_key` | fresh X-Wing key per derivation session |
| `proof` | the app, built over `label` and `BCS(response_enc_key)` (§3.4) |

All of it comes from one read, so the committee, keys and epoch change are consistent with each other.

---

## 5. PQ session and message formats

The formats the Rust side must reproduce byte for byte. All hashes are SHA3-256. The protocols are described in [`protocols.md`](./protocols.md) §6.

### 5.1 $R_q$ element

- An element is a `vector<u64>` of exactly 1280 limbs in coefficient form (not NTT form).
- Coefficient $j$ ($0 \le j < 256$) occupies limbs $[5j, 5j+5)$, as little-endian 64-bit limbs.
- Every coefficient must be canonical, i.e. $< q$. The chain aborts on a non-canonical element (`pq_rq::E_BAD_ELEMENT`).
- $q$ is the ACE-PQPRF-v1 prime: the Proth prime $c \cdot 2^{264} + 1$ with $c = \texttt{0x4b95623e69f937}$ ($\log_2 q = 318.24$; frozen in `worker-components/pilvi/SPEC.md` §1.1).
- BCS(element) = `80 0a` (ULEB128 of 1280) ‖ 10240 bytes, for a total of 10242 bytes.
- Evaluation point $\beta_i = X^{16i}$ (a 32nd root of unity), with $i$ the 0-based index **within a committee**.

### 5.2 Openings, leaves, commitments

- **Opening for position $p$:** 55 elements $e_0..e_{53}$ (the rank-54 secret vector evaluated at the position's $\beta$), $e_{54}$ (the Π_LA mask $r$ at the same point), and a 32-byte salt $\gamma_p$. The chain fixes only the values below. The X-Wing plaintext that carries the opening (and $z$) point-to-point is specified in `worker-components/pilvi/SPEC.md` §11.5 (plaintext version 1), and the dealer's derivations (polynomials, mask, salts and the per-position X-Wing `eseed`, all from one dealing seed) in SPEC.md §11.3. The point-to-point message framing is §5.8 below.
- **Leaf:** $\text{leaf}_m$ = SHA3-256(BCS($e_m$)).
- **Commitment** (1851-byte preimage, the same in both modes):

```
c_p = SHA3-256( "ACE-PQVSS-v1/commit"   (19 B)
              ‖ session_addr            (32 B)
              ‖ u64 p                   (8 B)    global position, see §5.4
              ‖ γ_p                     (32 B)
              ‖ leaf_0 ‖ … ‖ leaf_54   (55 × 32 B) )
```

- **ct digest:** SHA3-256(BCS(`pke::Ciphertext`)) of the X-Wing ciphertext sent to position $p$.
- **z hash:** posted in `on_dealer_commit`. $z$ itself travels off chain with every ciphertext.

```
z_hash = SHA3-256( "ACE-PQVSS-v1/z-hash"   (19 B)
                 ‖ session_addr           (32 B)
                 ‖ BCS(z) )               z: vector<vector<u64>>, all L elements, z_0 first
BCS(z) = ULEB128(L) ‖ BCS(z_0) ‖ … ‖ BCS(z_{L-1})        L = t (single) or t + t' - 1 (dual)
```

  Every element must be canonical. The test `test_z_hash_known_answer` pins a value: session `0x…dead`, $z$ = [`test_element(1)`, `test_element(2)`] gives `06ca272cc523e604df279a9cd7d284c9c33acf654ce37ecde04246c29517eb08` (20,536-byte preimage). The challenge (§5.3) depends only on the commitments, so a dealer computes $d_m$, then $z$, then `z_hash`, and submits all of them in one commit transaction.

### 5.3 Fiat–Shamir challenge

The two modes use different domains. Both are computed once, in `on_dealer_commit`.

```
single:  seed = SHA3-256( "ACE-PQVSS-v1/challenge" (22 B) ‖ session_addr ‖ c_0 ‖ … ‖ c_{n-1} )

dual:    seed = SHA3-256( "ACE-PQVSS-v1/dual-challenge" (27 B) ‖ session_addr
                        ‖ u64 n ‖ u64 n' ‖ u64 t ‖ u64 t'
                        ‖ c_0 ‖ … ‖ c_{n+n'-1} )          old segment first

d_m = u256 little-endian of SHA3-256( seed ‖ u64 m )   for m in 0..54;   d_54 = 1
```

$d_m < 2^{256} < q$, and the same scalar applies in every CRT slot. `challenge_scalars(session)` returns $d_0..d_{54}$. The test `test_dual_challenge_seed_format` pins the dual preimage.

### 5.4 Positions, $z$ layout and the relation check

| | Single (`new_session*`) | Dual (`new_dual_session*`) |
|---|---|---|
| Positions $p$ | $0..n-1$ = `share_holders[p]` | old $i \mapsto p = i$; new $k \mapsto p = n + k$ |
| Evaluation point of $p$ | $\beta_p$ | $\beta_i$ for old $i$; $\beta_k$ for new $k$ |
| $z$ length | $t$ | $t + t' - 1$ |
| $z$ layout | $[z_0, .., z_{t-1}]$ | $[z_0, z^a_1..z^a_{t-1}, z^b_1..z^b_{t'-1}]$ |
| Polynomial checked at $p$ | $(z_0..z_{t-1})$ | old: $(z_0, z^a_1..z^a_{t-1})$, i.e. `z[0..t)`; new: $(z_0, z^b_1..z^b_{t'-1})$, i.e. `z[0]` then `z[t..t+t'-1)` |

Here $z_l = r_l + \sum_{m<54} d_m f^{(m+1)}_l$, coefficient by coefficient (a scalar times a ring element). In dual mode, $f^{(m+1)}$ is the combined coefficient list $[c_0, a_1.., b_1..]$. On reveal, the chain checks $e_{54} + \sum_{m<54} d_m e_m = P(\beta)$ in $R_q$, where $P$ is the polynomial checked at $p$ in the table above.

Both reveal-path entry points take at most 5 elements per call:
- `on_dealer_upload_z(element_start, elements)` uploads $z$ in order, once per session. After the last element the chain recomputes `z_hash` and moves the session to FAILED on a mismatch.
- `on_dealer_reveal(position, element_start, salt, elements)` reveals one opening in order (55 elements, so 11 calls of at most 51,210 B of elements each), with the salt only on the chunk that has `element_start = 0`. It requires all of $z$ to be uploaded first (`E_Z_NOT_UPLOADED`).

### 5.5 `pq_vss` on-chain state

`get_session_bcs(session)` returns BCS of:

```rust
struct PqVssSession {
    dealer:               [u8; 32],
    share_holders:        Vec<[u8; 32]>,   // dual: old ++ new (n + n')
    threshold:            u64,             // t (dual: of the old segment)
    holder_infos:         Vec<Option<HolderInfo>>, // per position: key of the holder, or None (§5.7)
    state_code:           u8,              // 0 COMMIT, 2 ACK, 3 REVEAL, 4 SUCCESS, 5 FAILED, 6 CANCELLED (1 unused)
    deal_time_micros:     u64,             // commit time = ACK window start
    commitments:          Vec<Vec<u8>>,    // c_p, 32 B each
    ct_digests:           Vec<Vec<u8>>,
    challenge_seed:       Vec<u8>,         // 32 B once committed
    z_hash:               Vec<u8>,         // 32 B once committed
    share_holder_acks:    Vec<bool>,       // per position
    reveal_verified:      Vec<bool>,       // per position
    old_size:             u64,             // dual: n (positions [0, n) are the old segment); single: 0
    new_threshold:        u64,             // dual: t'; single: 0
}
```

Views `is_dual` (`old_size > 0`) and `dual_layout` → $(n, t, n', t')$ (aborts `E_POSITION_REQUIRED` on a single session). $z$ is on chain only after a reveal-path upload: `num_z_uploaded(session)` gives the count, and elements are read with `get_z_element(session, l)`. Revealed elements are read with `get_revealed_element(session, p, m)` and `get_revealed_salt(session, p)`; the `RevealStore` table key is $p \cdot 55 + m$.

### 5.6 `pq_dkg`, `pq_dkr` and `pq_recon` state, the reconstruction hash

The reconstruction result hash. **Normative definition: `worker-components/pilvi/SPEC.md` §10.5 (`pilvi::opening_digest`).** Only the Rust nodes compute it. The chain treats it as an opaque 32-byte value and only compares digests for equality. Restated here for convenience:

```
d = SHA3-256( "ACE-PQPRF-v1/DKR-X"   (18 B, ASCII)
            ‖ recon_session_addr     (32 B, raw address bytes = its BCS)
            ‖ x_body )               (551,232 B)
```

- `x_body` is the pilvi **module-element body** of $x = \Delta(0)$ (SPEC.md §4): 54·256 canonical NTT-domain values, 319 bits each, little-endian bit-packed.
- `x_body` has no 3-byte wire header, and the preimage has no length prefixes.
- It is **not** the coefficient-form `pq_rq` encoding of §5.1.
- `pq_recon::vote(holder, recon_session, d)` requires exactly 32 bytes and a ledger timestamp strictly below `deadline_micros`; a late vote aborts with `0x30005`. The first hash with $f + 1$ votes is `result_hash`.
- `pq_dkr::on_new_holder_ack(new_holder, dkr_session)` requires state AWAIT_NEW_HOLDER_ACKS and a ledger timestamp strictly below `ack_deadline_micros`; a late ACK aborts with `0x30009`.
- Known answers live in `test-fixtures/pilvi-dkr-c-kat-v1.json` (`cases[*].expected.digest_hex`, with `session_hex` = `00 01 … 1f`). The Move tests use arbitrary opaque hashes, because Move does not own this encoding.

`pq_dkr::get_session_bcs(session)` returns BCS of:

```rust
struct PqDkrSession {
    caller:             [u8; 32],
    original_session:   [u8; 32],      // root pq_dkg = keypair_id
    previous_session:   [u8; 32],      // pq_dkg / pq_dkr whose output current_nodes hold
    old_epoch_change:   [u8; 32],      // the epoch change current_nodes store their shares under
    expected_usage:     u64,
    note:               String,
    current_nodes:      Vec<[u8; 32]>, // old committee = old segment of every dual session
    current_threshold:  u64,
    new_nodes:          Vec<[u8; 32]>, // new committee = new segment
    new_threshold:      u64,
    state_code:         u8,            // 1 DUAL_GEN_MASK, 2 DONE, 3 FAIL, 4 PUBLISH_MASKED_SECRET, 5 AWAIT_NEW_HOLDER_ACKS
    vss_sessions:       Vec<[u8; 32]>, // [j] dealt by current_nodes[j]
    q_rho:              Vec<u64>,      // every successful dual session, ascending; empty until frozen, then ≥ n − f entries
    recon_session:      [u8; 32],      // the old holders' pq_recon; all zero until Q_rho is frozen
    new_holder_acks:    Vec<bool>,     // empty until x is public, then n' entries
    epoch_change:       [u8; 32],      // the attempt's epoch-change id (§5.7)
    old_infos:          Vec<Option<HolderInfo>>, // [j] key of current_nodes[j]
    new_infos:          Vec<Option<HolderInfo>>, // [k] the same for new_nodes[k]
    vss_start_micros:   u64,           // start of the dealing phase (the last dual session created); 0 before
    ack_deadline_micros: u64,          // exclusive, 0 until x is public, then that time + 300,000,000
}
```

`pq_recon::get_session_bcs(session)` returns BCS of:

```rust
struct PqReconSession {
    caller:          [u8; 32],
    holders:         Vec<[u8; 32]>,    // n holders, threshold f + 1
    sources:         Vec<[u8; 32]>,    // the sharings whose shares each holder sums
    infos:           Vec<Option<HolderInfo>>, // [i] key of holders[i]
    votes:           Vec<Vec<u8>>,     // [i] the 32 B hash holders[i] voted for (empty = not yet)
    state_code:      u8,               // 0 ACTIVE, 1 DONE, 2 FAIL
    result_hash:     Vec<u8>,          // 32 B once DONE
    deadline_micros: u64,              // exclusive deadline for votes, creation + 300,000,000
}
```

`pq_dkg::get_session_bcs(session)` returns BCS of:

```rust
struct PqDkgSession {
    caller:           [u8; 32],
    workers:          Vec<[u8; 32]>,
    threshold:        u64,
    expected_usage:   u64,
    note:             String,
    state:            u8,                     // 0 START_VSSS, 1 VSS_IN_PROGRESS, 2 DONE, 3 FAIL, 4 AWAIT_WORKER_ACKS
    vss_sessions:     Vec<[u8; 32]>,          // [j] dealt by workers[j]
    qualified:        Vec<bool>,              // [j]: session j succeeded; empty until Q is frozen (then ≥ n − f true)
    worker_acks:      Vec<bool>,              // [i]: workers[i] persisted its share; empty until Q is frozen
    ack_deadline_micros: u64,                 // exclusive; 0 until Q is frozen, then freeze time + 300,000,000
    epoch_change:     [u8; 32],
    worker_infos:     Vec<Option<HolderInfo>>, // [i] key of workers[i]
    vss_start_micros: u64,
}
```

The dealing phase of either module ends at the latest at `vss_start_micros + pq_vss::dealing_phase_micros()` ([`protocols.md`](./protocols.md) §6.3). A holder info is `Some(HolderInfo)` or `None` (no key; §5.7). Both modules take the attempt's epoch-change id and the infos (one per worker; `pq_dkr`: one per old and one per new node) in `new_session` and create every VSS session with `pq_vss::new_session` / `new_dual_session` (old segment first) from these infos. Each also has a `new_session_entry` that takes the infos as BCS `vector<Option<HolderInfo>>`, so a session can be created by a transaction without an epoch change around it. `pq_dkg::cancel` / `pq_dkr::cancel` (creator only; `epoch_change` on FAILED) cancel every open VSS session and move the DKG/DKR to its FAIL state.

### 5.7 Per-epoch worker keys and epoch-change ids

- **Epoch-change id.** The address of the attempt's `epoch_change` session (32 B). Every attempt is a session of its own, so a retried transition has a new id; it is not the epoch number. `0x0` means "none". Epoch-change views: `must_register(session, node)` (in `nxt_nodes`, or in `cur_nodes` and a secret is reshared), `registered(session, node)`, `holders(session)`, `registrations_bcs(session)` (below), `awaiting_keys(session)`, `failed(session)`, `failure_reason(session)` (0 none, 1 keys, 2 sub-session, 3 deadline), `deadlines_micros(session) → (AWAIT_KEYS deadline, overall deadline)`. `state_code`: 0 START_DKRS, 1 START_DKGS, 2 AWAIT_SUBSESSION_COMPLETION, 3 DONE, 4 AWAIT_KEYS, 5 FAILED.
- **Epoch changes in effect.** `StateView.epoch_change` (current) and `previous_epoch_change` (§4.5). Clients look up each node's endpoint and key for `epoch_change` (`NodeView`), not anything newer, which may already belong to the next transition. A FAILED attempt is rolled back by `network::touch` (event `EpochChangeAbandoned { epoch, session_addr, triggering_proposal_idx }`) and never recorded.
- **Registration** (`contracts/network/sources/epoch_change.move`). `register(worker, session, reg_data)` with `reg_data` = BCS `HolderInfo { pk: pke::EncryptionKey }` = `02 | c0 09 | 1216 B`: X-Wing only (`0x10007`), nothing after it (`0x10006`). Only a holder of the attempt (`0x50003`), once (`0x10005`), while the attempt is in AWAIT_KEYS (`0x30002`). `registrations_bcs(session)` = BCS `Registrations { holders: vector<address>, regs: vector<Option<HolderInfo>> }` = `ULEB(h) ‖ h × 32B ‖ ULEB(h) ‖ h × (00 | 01 ‖ HolderInfo)`; `regs[i]` is `holders[i]`'s registration. Final once the attempt left AWAIT_KEYS. At DONE `epoch_change` (through `epoch_state::finish_epoch_change`) copies the new committee's keys, and the user endpoints they registered in `worker_config`, into the epoch (`NodeView`, §4.5); at activation it takes them from the handoff (§4.4). There is no per-worker registry and nothing is retained across attempts.
- **Endpoints.** `ace_core::worker_config` (in the core package): `register_endpoints(worker, user_endpoint: String, peer_endpoint: String)` registers or replaces both endpoints of the signer's account (each 1 to 256 bytes, else `0x10001`); views `get_user_endpoint(address)` and `get_peer_endpoint(address)` (abort `0x60002` if none) and `has_endpoints(address)`; the resource `Endpoints { user, peer }` lives under the worker's account. The **user endpoint** is where clients send requests (`NodeView.endpoint` is a copy of it); the **peer endpoint** is where the other nodes pull what the protocols serve (§5.8).
- **Holder info.** `HolderInfo { pk: pke::EncryptionKey }` is the BCS of a registration; a registration is a `HolderInfo`. A VSS session's `holder_infos` (§5.5) hold one `Option<HolderInfo>` per position, as BCS `00` / `01 ‖ HolderInfo`: `epoch_change` passes its registrations (`None` for a holder that did not register) to `pq_dkg::new_session` / `pq_dkr::new_session`, which pass them to `pq_vss::new_session` / `new_dual_session`. The session keeps them; nobody looks a key up anywhere else. A `None` position gets no ciphertext (the dealer commits an all-zero `ct_digest`, which the chain ignores) and cannot ACK (`E_NO_KEY`, `0x30012`); it is served by the reveal path. Wrong info count: `E_INVALID_HOLDER_INFOS` (`0x10013` in `pq_vss`, `0x10003` in `pq_dkg`, `0x1000a` in `pq_dkr`); trailing bytes in an entry function's BCS: `E_MALFORMED_HOLDER_INFOS` (`0x10014`, `pq_vss`).
- **Key derivation** (off chain, [`protocols.md`](./protocols.md) §6.5): `epoch_seed` is 32 random bytes persisted in the state store under the epoch change its key is registered with; the X-Wing key pair is `keygen_from_seed(KDF(epoch_seed, "xwing-epoch-dk"))`. The dealing seed of VSS session `s` (32 raw address bytes) is `KDF(seed_s, s)`, where `seed_s` is 32 random bytes the dealer samples and persists before it commits. The maintainer erases it with everything else tagged with its epoch change, once that epoch change is no longer needed ([`protocols.md`](./protocols.md) §6.5). `KDF` is `vss_common::crypto::kdf`.

### 5.8 Point-to-point PQ messages (pulled by the recipient)

Recipients pull; nothing is pushed ([`protocols.md`](./protocols.md) §6.6). Every item is a path on the responder's **peer endpoint** (the one it registered in `worker_config`, §5.7), `GET {peer endpoint}{path}` with no body; the response is `application/octet-stream`, ≤ 4 MiB (the requester stops reading beyond that). A responder serves a path while its protocol keeps serving it (30 s after the last time), so what no protocol asks to serve any more is answered 503.

| Path | Item | Served by |
|---|---|---|
| `/dealings/<session>/<position>` | `DealingMsg` of one position of the `pq_vss` session | its dealer |
| `/recons/<recon session>/aggregate` | the responder's `AggregateMsg` | a holder of the `pq_recon` session |
| `/recons/<recon session>/reconstructed` | the raw reconstructed value | a holder that has it |

(`<session>` is the 32-byte address as 64 lowercase hex digits.)

| Status | Meaning | Requester |
|---|---|---|
| 200 | the item (`DealingMsg`, `AggregateMsg` or the raw value) | verify, store, then ACK or vote |
| 400 | not for this node (it is not the dealer of that session) | retry with backoff |
| 503 | not served (unknown path, or nothing serves it now) or not ready (commit not visible yet, dealing not loaded after a restart, a source share missing, the reconstruction not finished) | retry with backoff |
| 410 | never: the session is over, the reconstruction is over, or the aggregate share is withheld (answered while the path is still served, then 503) | stop asking for this item |
| 500 | local failure | retry with backoff |

```rust
//   Unsigned: anyone may ask for anything. Served if
//     dealing: this node is the dealer, the state is RECIPIENT_ACK or DEALER_REVEAL, and
//              holder_infos[position] is Some;
//     aggregate: the reconstruction is ACTIVE, this node has every source share, and ACKed more
//              than f of the listed VSS sessions (protocols.md §6.4 step 3);
//     result: the reconstruction is DONE and this node has the value.
//   What a response holds is encrypted to the holder it is for (a dealing), signed by its sender
//   and checked by the asker (an aggregate share), or public (the result).

struct DealingMsg { version: u8 /* 1 */, vss_session: [u8; 32], position: u64, ct: Vec<u8> }
//   ct = BCS(pke::Ciphertext::XWing) to the key the session lists for the position, AD = "ACE-PQVSS-v1/dealing-ct" ‖ vss_session ‖ u64 position,
//        derandomized with the dealing's eseed (pilvi SPEC.md §11.3), so a restarted dealer serves the same bytes;
//        the plaintext carries the opening and z (pilvi SPEC.md §11.5)
//   accepted only if (vss_session, position) is what was asked and SHA3-256(ct) equals the on-chain ct_digests[position]

struct AggregateMsg {
    version: u8 /* 1 */, recon_session: [u8; 32], sender: [u8; 32], sender_pos: u64,
    share: Vec<u8> /* pilvi masked-opening wire object, kind 0x03, header index sender_pos */,
    sender_pk: Vec<u8> /* 32 B Ed25519 */, sig: Vec<u8> /* 64 B */,
}
//   sig = Ed25519 by the sender's account key over
//         "ACE-PQ-RECON-AGGREGATE-v1" ‖ recon_session ‖ u64 sender_pos ‖ SHA3-256(share)
//   not encrypted; accepted only if (recon_session, sender_pos) is what was asked,
//   SHA3-256(sender_pk ‖ 0x00) is the sender's on-chain authentication key,
//   sender = holders[sender_pos], and the share's own index is sender_pos
//
// The result is the raw 551,232 B module-element body of x (§5.6), accepted only if its
// `d` (above) equals the on-chain `result_hash`.
```

Source: `worker-components/network-node/src/pq/wire.rs` (`aggregate_signing_message`, `MAX_RESPONSE_BYTES`), `maintainer_data_server.rs` (route, status codes, serve TTL), `pq/pull.rs` (requester, timeout, read caps) and `pq/keys.rs` (`dealing_ad`).

### 5.9 What the request path reads from the state store

A node has no secrets endpoint. The protocols write, and the request path (the node's `POST /` handler, in the maintainer's process or a separate handler process) reads, the node's state store ([`../operators/state-store.md`](../operators/state-store.md)):

- **Epoch index.** `v1/epoch/<N>` (`N` in decimal) holds `epoch_change (32) ‖ count (u32 BE) ‖ count × (keypair_id (32) ‖ session (32))`: the epoch change that set up epoch `N`, and for each secret of the epoch the DKG or DKR session whose output is this node's share of it. The maintainer keeps it: it writes the current epoch's entry from the network snapshot, keeps the previous epoch's until its serve window has passed, and deletes the other entries (`pq/retention.rs`, `sync_epoch_index`). An epoch with no PQ epoch change has no entry.
- **Epoch keys.** `v1/ec/<ec>/seed` holds a 32-byte epoch seed; the node's X-Wing decapsulation key for epoch change `<ec>` is `keygen_from_seed(KDF(seed, "xwing-epoch-dk"))` (`pq/keys.rs`, `share_keypair`). The request path takes `<ec>` from the index entry of the envelope's epoch (§3.5, step 1).
- **Shares.** `v1/shares/<session>/my-result` holds a share record: `0x02 ‖ producing session (32 B) ‖ expected usage (u64, big endian) ‖ pilvi share wire bytes` (SPEC.md §4, kind `0x01`, 551,235 B). A share never changes under its producing session. The record's usage is the secret's on-chain usage mask, which the DKG or DKR read from its session when it created the share. A request is served from the share of the session its epoch's index entry lists for the requested `keypair_id`; none listed: 404.
- **Caching.** Reads (index entry, key, share) are reused for 5 s (1 s when nothing was found). A key or share erased from the store can therefore still be served for up to 5 s, and one just written is served after at most 1 s.
- **Lifetime.** What is in the store is what is served. The maintainer erases an epoch's keys and shares, and its index entry, [30 s after the epoch stops being current](../auditor/protocols.md) (§6.5), so the serve window is the store's content.

Source: `worker-components/network-node/src/secrets.rs` (`StoreSecrets`), `pq/shares.rs` (`encode_share_record`).

---

## 6. Endianness cheat sheet

| Field type | Endianness | Where it shows up |
|------------|------------|-------------------|
| u64 (BCS) | **LE** | epoch, times, usage, positions |
| ULEB128 | LSB first | all BCS lengths and enum tags |
| $R_q$ coefficient | 5 × u64 limbs, **LE** | §5.1 |
| Challenge scalar $d_m$ | u256 **LE** of a SHA3-256 output | §5.3 |
| Pilvi NTT-domain values | 319-bit, LE bit-packed | partials, shares, `x_body` (pilvi SPEC.md §4) |

---

## 7. Test coverage of wire formats

| Test | Location | Asserts |
|------|----------|---------|
| `pke_xwing::tests::{draft_kem_test_vectors,cross_impl_fixtures,bcs_layout_and_validation}` (Rust) | `worker-components/vss-common/src/pke_xwing.rs` | X-Wing draft-11 KATs; Rust and TS derandomized ciphertexts byte-identical; cross-decrypt; scheme-2 layout |
| `pke_xwing.test.ts` (TS) | `ts-sdk/tests/` | Same KATs and fixtures from the TS side; outer `02` dispatch |
| Move `pke_xwing::test_*`, `pke::test_xwing_*` | `contracts/pke/sources/` | Scheme-2 decoder on fixture goldens |
| Move `epoch_change_keys_tests` | `contracts/network/tests/` | §5.7: `register` (holders only, once, AWAIT_KEYS only, trailing bytes), a position with no key cannot ACK, the deadline rule |
| Move `epoch_spec_tests`, `handoff_tests` | `contracts/network/tests/` | §4.3, §4.4: round trip; unknown variant and trailing bytes abort; usage checks |
| `network-view-spec.test.ts` (TS) | `ts-sdk/tests/` | §4.3, §4.4 against literal hex |
| `network-view-state.test.ts` (TS) | `ts-sdk/tests/` | §4.5 parsed from bytes laid out field by field |
| `state_view::tests::{view,handoff,reader}` (Rust) | `worker-components/network-node/src/state_view/tests/` | §4.5 decoded in Move field order; handoff fallback; reading rule |
| Move `network_activation_tests`, `network_handover_tests` | `contracts/network/tests/` | Activation from a handoff; the handoff written at a switch |
| `proposal.test.ts` (CLI) | `cli/src/commands/` | §4.3 written from the proposal file |
| `verify::tests::{payload_layout,worker_request,hook}` (Rust) | `worker-components/network-node/src/verify/tests/` | §3.3: payload BCS and `x` against literal hex; variant 4 round trip, other variants rejected by index. §3.4: the hook's function name and argument bytes; only `[true]` serves; a Solana contract is refused before any call |
| `http_server::tests::{routing,preflight,client_decoding,wire_fixture}` (Rust) | `worker-components/network-node/src/http_server/tests/` | §3: envelope routing, epoch-change AD and payload match, variant rejection, 503/404 bodies, a request that reaches the hook, response layout (4184 B), robust decoding; `pq-prf-wire-v1.json` regenerates identically |
| `pq-prf-aptos.test.ts` (TS) | `ts-sdk/tests/` | §3 from the TS side: payload, `x`, both ADs, variant 4 and the derandomized envelope byte-identical to Rust; opens the Rust responses; the session against fake nodes behind a hook that binds the response key (the proof is built over `getResponseEncKey()`; a proof over another key is refused; ≤ f faulty: same output; > f: error) |
| Move `prf_label_keys_tests` | `scenarios/prf-label-keys/contract/tests/` | §3.4 for the example app: the label key's signature over `BCS(label) ‖ response_enc_key` is accepted; the same proof with another response key, another key's signature, a malformed proof and an unregistered label are refused |
| Move `private_notes_tests` | `examples/private-notes-aptos/contract/tests/` | §3.4 for the per-account example: the account's own signature over its label and the response key is accepted; the same proof with another response key, another account's or a non-controlling key's signature, another app's message, an address without an account, and malformed labels and proofs are refused |
| `pilvi.test.ts` (TS) | `ts-sdk/tests/` | Client reconstruction and robust decoding reproduce `test-fixtures/pilvi-dprf-kat-v1.json` |
| Move `pq_rq::test_*_known_answers`, `test_eval_at_root_split` | `contracts/pq-vss/sources/pq_rq.move` | $R_q$ multiply-accumulate and evaluation against Python reference values |
| Move `pq_vss_tests`, `pq_vss_kat_tests` | `contracts/pq-vss/tests/` | §5.2–§5.5: dual layout, per-segment caps and evaluation, dual challenge preimage, `z_hash` known answer, z upload, cancellation; dealing KAT `test-fixtures/pq-vss-dealing-kat-v1.json` |
| `test-pq-vss-protocol`, `test-pq-dual-vss-protocol`, `test-pq-dkg-protocol`, `test-pq-dkr-protocol`, `test-pq-recon-protocol`, `test-pq-epoch-change-protocol` (scenarios) | `scenarios/` | §5.5–§5.8 end to end, one protocol at a time: sessions created from a list of holder keys, endpoints registered in `worker_config`, real nodes (`network-node pq-vss-dealer`, `pq-vss-recipient`, `pq-dkg`, `pq-dkr-src`, `pq-dkr-dst`, `pq-recon`, `pq-epoch-change`), pulls over HTTP, ACKs and votes, completion on chain, shares stored |
| pilvi DKR KAT `test-fixtures/pilvi-dkr-c-kat-v1.json` | `worker-components/pilvi` (normative for §5.6) | The reconstruction hash `d` (`pilvi::opening_digest`); the Move side only compares opaque digests |

If a wire format changes and some of these break while others pass, the implementations have drifted apart.
