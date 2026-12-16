# ACE Wire Formats

Authoritative byte-level reference for every BCS-encoded wire format in the ACE codebase. After PR #55, every wire type below is `#[derive(Serialize, Deserialize)]` in Rust, and every field's BCS encoding is determined mechanically from its Rust type. This doc is a human-readable mirror of those derivations.

For the cryptographic operations that produce / consume these bytes, see [`cryptography/`](./cryptography/). For protocol context, see [`protocols.md`](./protocols.md). For protocol-level term definitions (`keypair_id`, `epoch`, `identity`, etc.), see [`glossary.md`](./glossary.md).

---

## 0. BCS primer (the rules we use)

Aptos's [BCS](https://github.com/aptos-labs/bcs) is a deterministic, length-prefixed serialization. Rules used in this doc:

| Type | BCS encoding |
|------|-------------|
| `bool` | 1 byte (`0x00` / `0x01`) |
| `u8` | 1 raw byte |
| `u64` | 8 little-endian bytes |
| `[u8; N]` (fixed array) | N raw bytes (no length prefix) |
| `Vec<u8>` | `ULEB128(len) || raw bytes` |
| `Vec<T>` | `ULEB128(len) || (T encoded len times)` |
| `String` | `ULEB128(len) || UTF-8 bytes` |
| `Option<T>` | `0x00` (None) or `0x01 || T encoded` |
| `enum E` (derived) | `ULEB128(variant_index) || variant fields encoded` |
| `struct S { a, b, c }` (derived) | `a encoded || b encoded || c encoded` (declaration order) |

ULEB128 of 0..127 is exactly one byte. All ACE enum tags fit in one byte today.

> **Audit hook.** Every byte-level claim below derives from the Rust serde derives. If a Rust struct field is reordered or its type changes, the wire format changes. CI must run cross-implementation round-trip tests (TS ↔ Rust ↔ Move) to catch drift.

---

## 1. PKE wire formats

Defined in `worker-components/vss-common/src/pke.rs`, mirrored in `ts-sdk/src/pke/index.ts` and `contracts/pke/sources/pke.move`.

### 1.1 `pke::EncryptionKey`

```rust
enum EncryptionKey {
    ElGamalOtpRistretto255(ElGamalOtpRistretto255EncKey),    // tag 0
    HpkeX25519ChaCha20Poly1305(HpkeEncryptionKey),           // tag 1
    XWing(XWingEncryptionKey),                               // tag 2
}

struct ElGamalOtpRistretto255EncKey { enc_base: Vec<u8>, public_point: Vec<u8> }
struct HpkeEncryptionKey { pk: Vec<u8> }   // (pke_hpke_x25519_chacha20poly1305::EncryptionKey)
struct XWingEncryptionKey { pk: Vec<u8> }  // (pke_xwing::EncryptionKey), 1216 B = pk_M || pk_X
```

| Variant | Wire bytes (total) |
|---------|---------------------|
| ElGamalOtpRistretto255 | `00 \| 20 \| 32B enc_base \| 20 \| 32B public_point` = **67 B** |
| HpkeX25519ChaCha20Poly1305 | `01 \| 20 \| 32B pk` = **34 B** |
| XWing | `02 \| c0 09 \| 1216B pk` = **1219 B** |

Where `20` = ULEB128(32) and `c0 09` = ULEB128(1216). Inner `Vec<u8>` is sized but variable in principle. Canonical lengths are 32 for schemes 0 and 1 and 1216 for scheme 2. Every decoder (Move, Rust, TS) rejects any other length for scheme 2. Rust and TS also run the ML-KEM-768 encapsulation-key check.

### 1.2 `pke::Ciphertext`

```rust
enum Ciphertext {
    ElGamalOtpRistretto255(ElGamalOtpRistretto255Ciphertext),  // tag 0
    HpkeX25519ChaCha20Poly1305(HpkeCiphertext),                // tag 1
    XWing(XWingCiphertext),                                    // tag 2
}

struct ElGamalOtpRistretto255Ciphertext {
    c0: Vec<u8>, c1: Vec<u8>, sym_ciph: Vec<u8>, mac: Vec<u8>
}
struct HpkeCiphertext {
    enc: Vec<u8>, aead_ct: Vec<u8>
}
struct XWingCiphertext {
    kem_ct: Vec<u8>,   // 1120 B = ct_M(1088) || ct_X(32)
    aead_ct: Vec<u8>,  // ChaCha20-Poly1305 ct || 16 B tag
}
```

| Variant | Wire bytes |
|---------|------------|
| ElGamalOtpRistretto255 | `00 \| 20 \| 32B c0 \| 20 \| 32B c1 \| ULEB(L) \| L B sym_ciph \| 20 \| 32B mac` |
| HpkeX25519ChaCha20Poly1305 | `01 \| 20 \| 32B enc \| ULEB(L) \| L B aead_ct` (aead_ct = ct \|\| 16B Poly1305 tag) |
| XWing | `02 \| e0 08 \| 1120B kem_ct \| ULEB(L) \| L B aead_ct` (L = \|pt\| + 16, L >= 16). Overhead = 1139 B + \|ULEB(L)\| |

### 1.3 `pke::DecryptionKey` (per scheme)

These never appear on the wire as part of a request — they live only on the worker's disk / env-var — but they are BCS-encoded in their hex CLI form:

| Scheme | Layout | Total |
|--------|--------|------:|
| ElGamalOtpRistretto255 | `00 \| 20 \| 32B enc_base \| 20 \| 32B priv_scalar` | **67 B** |
| HpkeX25519ChaCha20Poly1305 | `01 \| 20 \| 32B sk` | **34 B** |
| XWing | `02 \| 20 \| 32B sk` (X-Wing seed; expanded with SHAKE256) | **34 B** |

The leading scheme byte is consumed by `pke_decrypt_bytes` (`worker-components/vss-common/src/pke.rs`) to dispatch.

### 1.4 Scheme 2 (X-Wing) notes and the per-epoch worker key

- **Tag.** The scheme byte equals the BCS enum variant index in Move and Rust (`XWing` is the third variant). Variants are append-only. A v5 decoder (Move, Rust or TS) given tag `02` aborts or errors with "unsupported scheme". This is why v1 `worker_config::PkeEncryptionKey` refuses scheme 2 (below).
- **Cryptography** (KEM, KDF label, AEAD, derand rules): [`cryptography/pke.md`](./cryptography/pke.md) §2. KDF `info` = ASCII `ACE/PKE/XWING-HKDF-SHA256-CHACHA20POLY1305/v1`.
- **Worker X-Wing keys live in `pq_share_key`, one per worker per epoch** (§11.7). There is no separate request key and no V2 resource in `worker_config`. The v1 `worker_config::PkeEncryptionKey` resource, its entry function and its view are unchanged, except that `register_pke_enc_key` now aborts (`EV1_SCHEME_NOT_ALLOWED`) on scheme 2.
- **Fixtures.** `test-fixtures/xwing-kem-draft-vectors.json` (draft-11 KATs) and `test-fixtures/xwing-pke-cross-impl.json` (Rust/TS/Move goldens; inner bytes, without the scheme byte).

---

## 2. Worker-request wire format

Defined in `worker-components/network-node/src/verify.rs`, mirrored in `ts-sdk/src/_internal/common.ts` (and `aptos.ts` / `solana.ts` for the per-chain inner types).

### 2.1 Outer envelope

The HTTP request body (`POST /`) is the **hex string** of a BCS `pke::Ciphertext` (§1.2). Wire-decoded, the plaintext is:

```rust
enum WorkerRequest {
    DecryptionBasicFlow(DecryptionBasicFlowRequest),    // tag 0
    DecryptionCustomFlow(DecryptionCustomFlowRequest),  // tag 1
    ThresholdVrf(ThresholdVrfRequest),                  // tag 2
    Reconstruction(ReconstructionRequest),              // tag 3 (disaster recovery)
    PqPrf(PqPrfRequest),                                // tag 4 (post-quantum threshold PRF, §2.9)
}
```

There are two envelopes. The worker tells them apart by the outer ciphertext's scheme tag:

| Envelope | Outer ciphertext | Key | AD | Allowed plaintext tags |
|---|---|---|---|---|
| v1 | scheme 0 or 1 | the worker's long-term `worker_config::PkeEncryptionKey` (never scheme 2, §1.4) | none | 0, 1, 2, 3 |
| PQ | scheme 2 (`02 e0 08 …`) | the worker's per-epoch X-Wing key `pq_share_key` for epoch change `E` (§11.7) | `"ACE-PQPRF-v1/request" ‖ E` (52 B) | 4 only |

A tag-4 request inside a v1 envelope, or any other tag inside a PQ envelope, is rejected (400). Tags 0–3 are handled exactly as before; the PQ envelope is only tried for scheme-2 ciphertexts, which no v1 key can open.

Decryption variants carry an explicit `primitive: u8` (on-chain secret primitive id: `0`=shortpk, `1`=shortsig, `3`=shortsig-stream) so the handler serves the correctly-formatted share and enforces the on-chain usage bit, instead of guessing from the share's group. The handler validates `crypto::group_scheme_for_primitive(primitive) == share.group_scheme` and `secret_usage::usage_for_primitive(primitive)` against the share's usage mask, rejecting otherwise. This `u8` replaces the legacy `tibe_scheme` field; it is positionally identical and byte-compatible (block values `0`/`1` are unchanged). Streaming (`3`) returns a share tagged as shortsig (`0x01`), byte-identical to a block-shortsig share.

### 2.2 `DecryptionBasicFlowRequest`

```rust
struct DecryptionRequestPayload {
    keypair_id:        [u8; 32],
    epoch:             u64,
    contract_id:       ContractId,
    domain:            Vec<u8>,           // app-specific label (called `label` in spec docs and Move; field is named `domain` for historical reasons — see glossary)
    ephemeral_enc_key: pke::EncryptionKey,
}

struct DecryptionBasicFlowRequest {     // tag 0
    payload:           DecryptionRequestPayload,
    proof:             ProofOfPermission,
    primitive:         u8,
}
```

Wire layout:

```
after outer `00`: [DecryptionRequestPayload] [ProofOfPermission] [1B primitive]
```

### 2.3 `DecryptionCustomFlowRequest`

```rust
struct DecryptionCustomFlowRequest {    // tag 1
    keypair_id:  [u8; 32],
    epoch:       u64,
    contract_id: ContractId,
    label:       Vec<u8>,
    enc_pk:      pke::EncryptionKey,
    proof:       CustomFlowProof,
    primitive:   u8,
}
```

Wire layout:

```
after outer `01`: [32B keypair_id] [8B epoch LE] [ContractId] [ULEB | label] [EncryptionKey] [CustomFlowProof] [1B primitive]
```

### 2.4 `ContractId`

```rust
enum ContractId {
    Aptos(AptosContractId),    // tag 0
    Solana(SolanaContractId),  // tag 1
}

struct AptosContractId {
    chain_id:      u8,
    module_addr:   [u8; 32],
    module_name:   String,
}

struct SolanaContractId {
    known_chain_name: String,    // e.g. "mainnet-beta", "devnet"
    program_id:       Vec<u8>,   // 32 bytes
}
```

| Variant | Wire bytes |
|---------|------------|
| Aptos | `00 \| 1B chain_id \| 32B module_addr \| ULEB(\|module_name\|) \| UTF-8` |
| Solana | `01 \| ULEB(\|known_chain_name\|) \| UTF-8 \| ULEB(32) \| 32B program_id` |

### 2.5 `ProofOfPermission` (basic flow)

```rust
enum ProofOfPermission {
    Aptos(AptosProofOfPermission),    // tag 0
    Solana(SolanaProofOfPermission),  // tag 1
}

struct AptosProofOfPermission {
    user_addr:    [u8; 32],
    pk_scheme:    u8,
    public_key:   Vec<u8>,
    sig_scheme:   u8,
    signature:    Vec<u8>,
    full_message: String,
}

struct SolanaProofOfPermission {
    inner_scheme: u8,            // 0 = legacy, 1 = versioned
    txn_bytes:    Vec<u8>,
}
```

The worker dispatches on the `(pk_scheme, sig_scheme)` pair. `public_key` and `signature` are framed as `Vec<u8>` here only for the table — the worker actually decodes the inner bytes per scheme via a custom serde impl (see `worker-components/network-node/src/verify/aptos/`). Supported pairings:

| `pk_scheme` | `sig_scheme` | Account type |
|-------------|--------------|--------------|
| 0 | 0 | Legacy Ed25519 (`Ed25519PublicKey` + `Ed25519Signature`) |
| 1 | 1 | `AnyPublicKey` / `AnySignature` (SingleKey). Inner variants: `Ed25519`, `Secp256k1Ecdsa`, `Secp256r1Ecdsa`+`WebAuthn` (passkeys), `Keyless`, `FederatedKeyless` |
| 2 | 2 | Legacy K-of-N `MultiEd25519` (`Scheme::MultiEd25519 = 0x01`). Flat-concat wire layout (`pk_1‖…‖pk_N‖threshold` and `sig_1‖…‖sig_K‖bitmap[4]`). Predates `MultiKey`; only raw Ed25519 positions. |
| 3 | 3 | `MultiKey` / `MultiKeyAuthenticator` (K-of-N over all five `AnyPublicKey` variants) |
| 4 | 4 | Bare `KeylessPublicKey` / `KeylessSignature` |
| 5 | 4 | `FederatedKeylessPublicKey` paired with `KeylessSignature` |

`full_message` is the UTF-8 pretty-message string the wallet signed over (or its hex form for the AptosConnect wallet path). For `pk_scheme=1` `AnyPublicKey<Secp256r1Ecdsa>`+`AnySignature<WebAuthn>` (passkeys), `full_message` is `hex(authenticator_data || SHA-256(clientDataJSON))`. For MultiKey requests with a WebAuthn position, the WebAuthn arm binds to the request payload via `clientDataJSON.challenge` (not `full_message`), so a single shared `full_message` covers the pretty-message-signing positions without breaking the WebAuthn one.

### 2.6 `CustomFlowProof` (custom flow)

```rust
enum CustomFlowProof {
    Aptos(Vec<u8>),               // tag 0; arbitrary payload, contract-defined
    Solana(SolanaProofOfPermission),  // tag 1; same shape as basic flow
}
```

### 2.7 Worker response

Each worker returns the **hex string** of:
```
pke_encrypt(ephemeral_enc_key, BCS(t-ibe::IdentityDecryptionKeyShare))
```

The `IdentityDecryptionKeyShare` BCS layout is (TS reference: `ts-sdk/src/t-ibe/bfibe-bls12381-shortpk-otp-hmac.ts::IdentityDecryptionKeyShare`):

```rust
struct IdentityDecryptionKeyShare {
    eval_point:  [u8; 32],   // Fr scalar (worker index + 1, LE)
    idk_share:   Vec<u8>,    // 96B (G2, scheme 0) or 48B (G1, scheme 1)
    proof:       u8,         // currently always 0x00 (no per-share proof; reserved)
}
```

Total bytes (excluding wire ULEBs): **129 B (scheme 0)** or **81 B (scheme 1)**. A request for the streaming primitive (`3`) returns the **same 81 B shortsig share (tag `0x01`)** — the worker reuses the shortsig extraction branch and only enforces a different usage bit.

### 2.8 Streaming ciphertext chunks (StreamIBE) — **not BCS**

StreamIBE (primitive `3`, see [`cryptography/t-ibe.md §3`](./cryptography/t-ibe.md)) is the one
t-IBE ciphertext that is **not** a length-prefixed BCS object: true streaming can't size the body up
front, and there is no single ciphertext object — only a header chunk plus segment chunks. The DEM
runs entirely client-side (no Rust worker produces/consumes these bytes), so the layout is pinned by
the TS↔Python cross-impl vectors (`test-fixtures/python-sdk-cross-impl.json → t_ibe_shortsig_aead_stream`),
not by serde derives. On-storage bytes:

```
0x03                         1-byte stream marker (= the primitive)
c0                           G2 compressed, 96 bytes (no ULEB length prefix)
seg_0 ‖ … ‖ seg_{k-1}        each = ct_i ‖ 16B Poly1305 tag; read to EOF
```

Non-final segments are exactly `65536 + 16` bytes; the final one is the remainder; plaintext length
and segment count are recovered from the total length. The scheme-tagged `MasterPublicKey` /
`IdentityDecryptionKeyShare` used with streaming are the ordinary shortsig-aead (`0x01`) BCS objects.

### 2.9 `PqPrfRequest` (tag 4): post-quantum threshold PRF derive

Derives a 32-byte value from a PQ secret (usage `USAGE__PILVI_DPRF_13824_Q318 = 16`, `SecretInfo.scheme = 254`) for `(contract, account, label)`. Aptos only. Math and the partial format are frozen in `worker-components/pilvi/SPEC.md` (§2–§5); this section fixes the bytes around them. All strings are ASCII without a terminator, `‖` is concatenation, addresses are 32 raw bytes.

**Request envelope.** The client sends one request per worker of `cur_nodes`:

```
E       = network::state_view_v1_bcs().pq_current_epoch_change   // epoch-change id (32 B address); must be ≠ 0x0
ek_w    = pq_share_key::get_key_bcs(worker, E)      // BCS pke::EncryptionKey, scheme 2 (1219 B)
ad_req  = "ACE-PQPRF-v1/request" ‖ E                // 20 + 32 = 52 B
ct_req  = X-Wing PKE encrypt(ek_w, BCS(WorkerRequest::PqPrf(req)), ad_req)   // randomized (§1.4)
body    = hex( BCS(pke::Ciphertext::XWing(ct_req)) )
```

```rust
struct PqPrfRequestPayload {
    keypair_id:       [u8; 32],             // the PQ secret (address of its pq_dkg session)
    epoch_change:     [u8; 32],             // E (where v1 has `epoch`: PQ keys and shares are indexed by epoch change)
    contract_id:      ContractId,           // must be Aptos (§2.4)
    label:            Vec<u8>,
    account_address:  [u8; 32],
    response_enc_key: pke::EncryptionKey,   // must be scheme 2 (X-Wing); fresh per derivation session
}

struct PqPrfRequest {                       // tag 4
    payload:    PqPrfRequestPayload,
    auth_proof: AptosProofOfPermission,     // §2.5, same verifier as ThresholdVrf
}
```

Wire layout: `04 | 32B keypair_id | 32B epoch_change | ContractId | ULEB | label | 32B account_address | 02 c0 09 1216B pk | AptosProofOfPermission`.

- **Signature binding.** As for `ThresholdVrf`: the wallet's `fullMessage` must contain `"0x" ‖ hex(BCS(payload))`; passkeys sign the challenge `SHA3-256( SHA3-256("ACE::PqPrfRequestPayload") ‖ BCS(payload) )`. The payload has the same field shapes as `ThresholdVrfRequestPayload`, but a signature only authorizes the flow its `keypair_id` supports: the worker serves `PqPrf` only for keys with usage bit 16, and `ThresholdVrf` only for keys with bit 4, and no secret has both.
- **Binding the response key** in the signed payload stops a worker that saw a request from replaying its proof to the others with its own key.
- **Derivation input `x`** (not a field; both sides compute it from the payload, so the worker never takes `x` or `y` from the client):

  ```
  x = BCS(String "ace.threshold-vrf.input.v1") ‖ keypair_id ‖ BCS(contract_id) ‖ account_address ‖ BCS(label)
  ```

  These are the exact bytes of the tVRF input. Sharing the prefix is safe: `H` and the output KDF carry their own `ACE-PQPRF-v1/…` separators, and `keypair_id` names a PQ secret.

**Worker** (`network-node/src/http_server/flows/pq_prf.rs`):

1. Decrypt the envelope with the epoch key of epoch change `E'` for `E'` in (current, then previous while in the buffer window), each with its own `ad_req`. None opens it: **503** (body lists the epoch changes it holds keys for; e.g. the node lost its epoch seed and sits out, see [`operators/state-store.md`](../operators/state-store.md#what-happens-on-state-loss)). The plaintext must be tag 4 and `payload.epoch_change = E'` (else 400).
2. Look up this node's share of `(keypair_id, E')`; none: **404** (body: the node sits out until the next DKR, see [`operators/state-store.md`](../operators/state-store.md#what-happens-on-state-loss)). The secret's usage must allow bit 16 (else 400). `response_enc_key` must be scheme 2 and `contract_id` Aptos (else 400).
3. Policy: the account proof (as `ThresholdVrf`) and the app's `on_ace_vrf_request(label, account, origin)` view (the tVRF hook). Failure: 403.
4. `y = H(x)` (SPEC.md §2), `c_i = ParEval(s_i, y)` (SPEC.md §3.1), `P` = the partial's wire bytes (SPEC.md §4: `01 02 i ‖ 3040 B`, 3043 B), `i` = the node's committee slot.
5. Respond (below).

**Response.**

```
ad_resp = "ACE-PQPRF-v1/response" ‖ SHA3-256(BCS(payload))   // 21 + 32 = 53 B
ct_resp = X-Wing PKE encrypt(response_enc_key, P, ad_resp)     // randomized
body    = hex( BCS(pke::Ciphertext::XWing(ct_resp)) )          // 02 e0 08 | 1120 B | f3 17 | 3059 B: 4184 B, 8368 hex chars
```

`ad_resp` ties a response to the exact request (epoch change, `x` and response key), so a partial from another request or another epoch change cannot be mixed in.

**Client** (`ts-sdk/src/pq-prf-for-aptos`):

- `n = |cur_nodes|` (4 ≤ n ≤ 20), `f = ⌊(n−1)/3⌋`, `t = f+1` ([`protocols.md`](./protocols.md) §9); not `cur_threshold`, which is the BLS threshold.
- A response from `cur_nodes[k]` counts only if it decrypts under `ad_resp`, parses as a partial (SPEC.md §4) and its header slot is `k`.
- Output `V` by robust decoding (SPEC.md §5: some set of ≥ `t+f` responders whose **every** t-subset reconstructs to `V`), then `out = SHA3-256("ACE-PQPRF-v1/KDF" ‖ V ‖ x)` (SPEC.md §3.5). No such set: error, never a value.

Statuses: 400 malformed / wrong tag / epoch-change mismatch / wrong key scheme / usage; 403 proof or policy; 404 no share (text body); 503 no epoch key opens the envelope (text body), or `/secrets` unavailable; 429; 500. Fixture: `test-fixtures/pq-prf-wire-v1.json` (a deterministic request and response, checked by Rust and TS).

---

## 3. IBE identity bytes (`fdd_bytes`)

The IBE identity passed to `hash_to_curve` is the BCS-concatenation of three fields, computed by both ends as:

```
identity := keypair_id (32B raw)
         || BCS(contract_id)        # (1 byte enum tag + chain-specific fields)
         || BCS(label)              # ULEB(len) || raw bytes
```

(In TS / Rust source the third argument is named `domain` for the basic flow and `label` for the custom flow; the bytes that go into the BCS-concat are the same.) This is implemented as `verify::identity_bytes(keypair_id, contract_id, label)` in Rust (`worker-components/network-node/src/verify.rs`) and as `FullDecryptionDomain.toBytes()` in TS (`ts-sdk/src/_internal/common.ts:115-160`).

> **Audit invariant.** A future change to ACE that, say, separates the `keypair_id` and `contract_id` for some new flow MUST keep `identity_bytes` byte-identical for already-encrypted ciphertexts to remain decryptable. The function above is the single source of truth.

---

## 4. Solana proof inner formats

Defined in `ace-anchor-kit/src/lib.rs`. Embedded inside the Solana txn's instruction data and validated by the worker.

### 4.1 `FullRequestBytes` (basic flow)

```rust
struct FullRequestBytes {
    keypair_id:        [u8; 32],
    epoch:             u64,
    ephemeral_enc_key: Vec<u8>,        // = bcs::to_bytes(&EncryptionKey)
    domain:            Vec<u8>,        // app-specific label (field name `domain` is historical, see §2.2)
}
```

Wire: `[32B keypair_id] [8B epoch LE] [ULEB(L) | L B enc_key_wire] [ULEB(D) | D B label]`.

### 4.2 `CustomFullRequestBytes`

```rust
struct CustomFullRequestBytes {
    keypair_id: [u8; 32],
    epoch:      u64,
    enc_pk:     Vec<u8>,
    label:      Vec<u8>,
    payload:    Vec<u8>,
}
```

Wire: `[32B] [8B] [ULEB|enc_pk] [ULEB|label] [ULEB|payload]`.

The worker's verification reconstructs these bytes locally and compares them byte-for-byte against the bytes embedded in the Solana txn's instruction data (after stripping the 8-byte Anchor discriminator + 4-byte LE vec-length).

---

## 5. Group elements

Defined in `contracts/group/sources/group.move` and `worker-components/vss-common/src/session.rs`.

### 5.1 `group::Element` enum (Move + Rust mirror)

```rust
enum BcsElement {
    Bls12381G1Element(BcsPublicPoint),  // tag 0
    Bls12381G2Element(BcsPublicPoint),  // tag 1
}

struct BcsPublicPoint { point_bytes: Vec<u8> }    // 48B (G1) or 96B (G2), compressed
```

Wire:
- G1 element: `00 | 30 | 48B compressed` (ULEB128(48) = 0x30) — **50 B**
- G2 element: `01 | 60 | 96B compressed` (ULEB128(96) = 0x60) — **98 B**

### 5.2 `group::Scalar` enum

```rust
enum BcsScalar {
    Bls12381Fr(BcsScalarBytes),    // tag 0
}

struct BcsScalarBytes { scalar_bytes: Vec<u8> }    // 32B LE
```

Wire: `00 | 20 | 32B LE` — **34 B**.

(Only one scheme defined today; the enum is over-specified for forward compatibility.)

### 5.3 PCS commitment, openings, and proofs

```rust
struct BcsPcsPublicParams {
    generator_g: BcsElement,
    generator_h: BcsElement,
}

struct BcsPcsCommitment { points: Vec<BcsElement> }

struct BcsPcsOpening {
    eval_position: u64,
    eval_value_p: BcsScalar,
    eval_value_r: BcsScalar,
}

struct BcsPcsDegreeCheckState {
    z_poly: Vec<BcsScalar>,
    accumulator: BcsElement,
    next_eval_position: u64,
}

struct BcsSigmaDlogLinearProof {
    t_vals: Vec<BcsElement>,
    z_vals: Vec<BcsScalar>,
}
```

All defined in `worker-components/vss-common/src/session.rs` and exactly mirror the on-chain Move structs.

---

## 6. VSS / DKG / DKR sessions (BCS mirror)

Workers read on-chain session state via `*_bcs()` view functions and decode with `bcs::from_bytes` against these mirror types.

### 6.1 `vss::Session` mirror (`BcsSession` in `session.rs`)

```rust
struct BcsSession {
    dealer:                    [u8; 32],
    share_holders:             Vec<[u8; 32]>,
    threshold:                 u64,
    public_base_element:       BcsElement,
    previous_public_key:       Option<BcsElement>,
    pcs_context:               BcsPcsPublicParams,
    state_code:                u8,
    deal_time_micros:          u64,
    dealer_contribution_0:     Option<BcsDealerContribution0>,
    dealer_commitment_check:   BcsPcsDegreeCheckState,
    share_holder_acks:         Vec<bool>,
    dealer_contribution_1:     Option<BcsDealerContribution1>,
    next_public_key_to_verify: u64,
    public_keys:               Vec<BcsElement>,
}

struct BcsDealerContribution0 {
    pcs_commitment:         BcsPcsCommitment,
    private_share_messages: Vec<pke::Ciphertext>,    // one per holder
    dealer_state:           Option<pke::Ciphertext>,
    consistency_proof:      Option<BcsSigmaDlogLinearProof>,
}

struct BcsDealerContribution1 {
    shares_to_reveal:   Vec<Option<BcsPcsOpening>>, // length = n + 1; index 0 is always None
    public_keys:        Vec<BcsElement>,            // s_i * public_base_element over {0, ..., n}
    public_key_proofs:  Vec<Option<BcsSigmaDlogLinearProof>>,
}
```

The Move-side struct is in `contracts/vss/sources/vss.move:75-104`; field order is identical.
Current dealer workers set `dealer_state` to `None`.

**Plaintext shape of `private_share_messages[i]`** (after PKE decrypt):
```rust
struct BcsPcsOpening {
    eval_position: u64,
    eval_value_p: BcsScalar,
    eval_value_r: BcsScalar,
}
```

`eval_value_p` is the share value; `eval_value_r` is the Pedersen blinding value. The holder keeps `eval_value_r` private and uses it only to verify the opening against `pcs_commitment.points[eval_position]`.

### 6.2 `vss::DealerState` plaintext

`DealerContribution0.dealer_state` is optional. Current dealer workers set it
to `None` because they can re-derive their polynomial from a VSS-only seed
derived from the PKE decryption key and public session context. The legacy plaintext type is still defined in
`worker-components/vss-common/src/vss_types.rs::DealerState`:

```rust
enum DealerState {
    Bls12381Fr {                                     // tag 0
        n: u64,
        coefs_poly_p: Vec<Vec<u8>>,                  // each = 32B Fr LE
    },
}
```

### 6.3 `dkg::Session` and `dkr::Session`

Both have view functions returning BCS bytes (`get_session_bcs`); the mirror Rust structs live in the relevant worker crates (`dkg-worker`, `dkr-src`, `dkr-dst`). Field-by-field layouts are direct Rust mirrors of the Move source listed in [`protocols.md`](./protocols.md) §3.1 and §4.1.

---

## 7. `network::State` snapshot

The `state_view_v0_bcs()` view function returns a flat-ish `StateViewV0` BCS struct. The TS SDK and the worker both decode it. Roughly:

```rust
struct StateViewV0 {
    epoch:                  u64,
    epoch_start_time_micros: u64,
    epoch_duration_micros:  u64,
    cur_nodes:              Vec<[u8; 32]>,
    cur_threshold:          u64,                // BLS threshold of the current secrets
    secrets:                Vec<SecretInfo>,
    proposals:              Vec<Option<ProposalView>>,
    epoch_change_info:      Option<EpochChangeView>,
}

struct SecretInfo {
    current_session: [u8; 32],
    keypair_id:      [u8; 32],
    scheme:          u8,
    expected_usage:  u64,
    note:            String,
}

struct ProposalView {
    proposal:        ProposedEpochConfig,
    voting_session:  [u8; 32],
    votes:           Vec<bool>,             // votes[i]: cur_nodes[i] voted
    voting_passed:   bool,
}

struct ProposedEpochConfig {
    nodes:                 Vec<[u8; 32]>,
    threshold:             u64,             // ⌊|nodes|/2⌋ + 1
    epoch_duration_micros: u64,
    secrets_to_retain:     Vec<[u8; 32]>,
    new_secrets:           Vec<SecretRequest>,
    description:           String,
    target_epoch:          u64,
}

struct SecretRequest {
    expected_usage: u64,
    note:           String,
}

struct EpochChangeView {
    triggering_proposal_idx: Option<u64>,
    session_addr:           [u8; 32],
    nxt_nodes:              Vec<[u8; 32]>,
    nxt_threshold:          u64,            // ⌊|nxt_nodes|/2⌋ + 1
}
```

The `state_view_v1_bcs()` view function returns `StateViewV1`: the same `StateViewV0` bytes (byte-identical to `state_view_v0_bcs()` at the same ledger version), followed by 66 bytes of PQ fields:

```rust
struct StateViewV1 {
    v0:                            StateViewV0,
    pq_current_epoch_change:       [u8; 32],   // @0x0: none
    pq_previous_epoch_change:      [u8; 32],   // @0x0: none
    epoch_change_requires_pq_keys: bool,       // of v0.epoch_change_info; false if none runs
    epoch_change_failed:           bool,       // of v0.epoch_change_info; false if none runs
}
```

- `pq_current_epoch_change`: the epoch change that set up the current epoch (`@0x0` if epoch 0, or the epoch was entered without a PQ secret). Each worker's key registered for it in `pq_share_key` is its request-envelope key for the epoch (§2.9). `pq_previous_epoch_change`: the previous epoch's `pq_current_epoch_change`. Both are stored in `PqEpochChanges { current, previous }` at the service account and written at DONE (§11.7).
- `epoch_change_requires_pq_keys`: `epoch_change::requires_pq_keys` of the running epoch change (`v0.epoch_change_info.session_addr`). `epoch_change_failed`: `epoch_change::failed` of it, i.e. its state is FAILED (final). A FAILED attempt stays in `epoch_change_info` until the next `network::touch` rolls the network back and clears it. An attempt past its deadline that no transaction has marked FAILED yet shows as running.

`StateViewV0` keeps its layout: v5 workers decode it strictly, and `DiscoveryViewV0` embeds it. The network node (one read per maintainer iteration) and the TS SDK's PQ client (`pq-prf-for-aptos`) read v1; v5 workers and the other SDK, CLI and Rust SDK reads use v0. On a network contract without `state_view_v1_bcs` (the fullnode answers HTTP 400 with `{"message":"could not find view function by <ace>::network::state_view_v1_bcs","error_code":"invalid_input",…}`), the network node reads v0, runs as v5 and does no PQ work; it looks for v1 again every 60 s. Any other error of the v1 read skips that iteration. Every view response carries the ledger version it was read at (HTTP header `X-Aptos-Ledger-Version`); the network node uses it to tell older snapshots from newer ones ([`protocols.md`](./protocols.md) §9.5). A response without a usable header is still used, but nothing is erased on it.

Source of truth: `contracts/network/sources/network.move` (`StateViewV0`, `StateViewV1`, `build_state_view_v0`, `build_state_view_v1`; the producer), the consumers `ts-sdk/src/network/index.ts` (`StateViewV0`, `StateViewV1`) and `worker-components/network-node/src/state_view.rs`.

### 7.1 Proposal bytes

`network::new_proposal_v1(proposer, proposal_bcs)` takes the v1 proposal format: the BCS of `ProposedEpochConfig`'s fields in order, without `threshold`.

```rust
struct ProposalBytesV1 {
    nodes:                 Vec<[u8; 32]>,
    epoch_duration_micros: u64,
    secrets_to_retain:     Vec<[u8; 32]>,
    new_secrets:           Vec<SecretRequest>,
    description:           String,      // ≤ 1024 bytes
    target_epoch:          u64,
}
```

`network::new_proposal(proposer, proposal_bcs)` takes the v0 format: the same fields with `threshold: u64` between `nodes` and `epoch_duration_micros`. It aborts with `E_THRESHOLD_NOT_DERIVED` (24) unless `threshold` is $\lfloor n/2 \rfloor + 1$ for $n$ = `nodes.len()`. In both formats, bytes after `target_epoch` abort with `E_PROPOSAL_DESERIALIZATION_FAILED` (13), and the stored `ProposedEpochConfig` (shown in the snapshot above) has `threshold` $= \lfloor n/2 \rfloor + 1$ ([`protocols.md`](./protocols.md) §7.5).

Source of truth: `network::proposal_from_bcs` (the consumer); producers `cli/src/network-client.ts` (`serializeProposal`) and `scenarios/common/helpers.ts` (`serializeProposedEpochConfig`), both v1.

---

## 8. Aptos `pretty(decryption_request)` (signed message)

This is **not** a BCS struct — it's a UTF-8 string the user signs in basic-flow Aptos. The worker reconstructs the same bytes and checks the user's signature covers them. Format (literal):

```
ACE Decryption Request
keypairId: 0x{64 hex chars}
epoch: {decimal}
contractId:
  scheme: aptos
  inner:
      chainId: {decimal}
      moduleAddr: 0x{64 hex chars}
      moduleName: {string}
domain: 0x{hex of label bytes}
ephemeralEncKey: {hex of EncryptionKey BCS, no 0x prefix}
```

(Note the 6-space indent on the `inner:` fields — derived from `pad = "  ".repeat(indent + 2)` in TS. The literal label `domain:` is what the SDK emits today; the bytes after it are the app-specific label per the spec — see §2.2.)

Two acceptance modes (`worker-components/network-node/src/verify.rs::verify_aptos_sig`):
- The user's `fullMessage` literally contains this string, OR
- The user's `fullMessage` contains the lowercase hex of UTF-8(this string) — to support AptosConnect wallets which embed the message hex-encoded.

---

## 9. Endianness and field-encoding cheat sheet

| Field type | Endianness | Where it shows up |
|------------|------------|-------------------|
| BLS12-381 Fr scalar | **LE** in 32 bytes (canonical, mod r) | `BcsScalar`, share plaintexts, `eval_point` |
| BLS12-381 G1 / G2 | per `arkworks-rs` / `noble-curves` compressed convention (BE-ish in spec, but the byte layout is what's shipped — **don't reinterpret**) | `BcsElement`, MasterPublicKey, IDK shares |
| BLS12-381 Gt | custom: noble big-endian limbs reversed to LE-per-48B-limb (`bls12381GtReprNobleToAptos`) | t-IBE seed only |
| u64 (BCS) | **LE** | epoch, threshold, time fields |
| ULEB128 | LSB first | All BCS lengths and enum tags |
| Solana `compact-u16` | LSB first, max 3 bytes | Solana txn parsing only |

---

## 10. Test coverage of wire formats

Round-trip / cross-implementation tests that gate wire-format changes:

| Test | Location | Asserts |
|------|----------|---------|
| `pke::tests::round_trip` (Rust) | `worker-components/vss-common/src/pke_hpke_x25519_chacha20poly1305.rs:170-180` | HPKE encrypt then decrypt yields original plaintext |
| `pke::tests::*_bcs_round_trip` (Rust) | same | EncryptionKey / Ciphertext BCS round-trip with byte-count assertions |
| Move `test_*_from_bytes_golden` | `contracts/pke/tests/` | Move decoder matches a TS-produced golden vector |
| `pke_xwing::tests::{draft_kem_test_vectors,cross_impl_fixtures,bcs_layout_and_validation}` (Rust) | `worker-components/vss-common/src/pke_xwing.rs` | X-Wing draft-11 KATs; Rust and TS derand ciphertexts byte-identical; cross-decrypt; scheme-2 byte layout |
| `tests/pke_xwing.test.ts` (TS) | `ts-sdk/tests/` | Same KATs and fixtures from the TS side; outer `02` enum dispatch; legacy schemes reject AD |
| Move `pke_xwing::test_*`, `pke::test_xwing_*`, `worker_config::test_v*` | `contracts/pke/sources/`, `contracts/worker_config/sources/` | Scheme-2 decoder on fixture goldens; V2 key register/rotate/view; v1 rejects scheme 2 |
| `pnpm vitest` (TS) | `ts-sdk/tests/` | t-IBE schemes 0 and 1 round-trip; AEAD tamper rejection; wire-shape size assertions |
| Move `network_threshold_tests::test_new_proposal_*` | `contracts/network/tests/` | §7.1: v1 bytes parse with the derived threshold; trailing bytes abort; v0 bytes accepted only with the derived threshold |
| `proposal.test.ts` (CLI) | `cli/src/commands/` | §7.1: `serializeProposal` emits the v1 field order with no threshold |
| Scenarios (`pnpm full-happy-path`, etc.) | `scenarios/` | End-to-end: encrypt → DKG → decrypt across TS / Rust / Move |
| Move `pq_rq::test_*_known_answers`, `test_eval_at_root_split` | `contracts/pq-vss/sources/pq_rq.move` | $R_q$ multiply-accumulate and evaluation against Python reference values |
| Move `pq_vss_tests::test_dual_*`, `test_cancel*` | `contracts/pq-vss/tests/` | Dual layout, per-segment caps and evaluation, dual challenge preimage, cancellation |
| pilvi `test-fixtures/pilvi-dkr-c-kat-v1.json` | pilvi crate (normative for §11.6) | DKR opening digest `d_k`; the Move side only compares opaque digests |
| Move `pq_vss_tests::test_z_hash_known_answer`, `test_*z*` | `contracts/pq-vss/tests/` | §11.2 `z_hash` preimage against a Python-computed value; z upload (chunked, in order, once), mismatch → FAILED |
| `http_server::tests_pq_prf::*` (Rust) | `worker-components/network-node/src/http_server/tests_pq_prf.rs` | §2.9: envelope routing by scheme, epoch-change AD and payload match, tag/envelope pairing, 503/404 sit-out bodies, response layout (4184 B), robust decoding of all responses; `pq-prf-wire-v1.json` regenerates identically |
| `tests/pq-prf-aptos.test.ts` (TS) | `ts-sdk/tests/` | §2.9 from the TS side: payload, challenge, `x`, both ADs, tag 4 and the derand envelope byte-identical to Rust; opens the Rust responses; the session against fake workers (≤ f faulty: same output; > f: error) |
| `tests/pilvi.test.ts` (TS) | `ts-sdk/tests/` | Client reconstruction and robust decoding reproduce `test-fixtures/pilvi-dprf-kat-v1.json` |

If you change a wire format and any of the above breaks but the others pass, you have introduced a silent cross-implementation drift. CI runs all four.

---

## 11. Post-quantum formats (`pq_rq`, `pq_vss`, `pq_dkg`, `pq_dkr`, `pq_share_key`, PQ messages)

These are the formats the Rust side must reproduce byte for byte. All hashes are SHA3-256. `‖` is byte concatenation. `u64` is 8 bytes little-endian (BCS). Addresses are 32 raw bytes (BCS). Domain strings are ASCII without a terminator. The protocols are described in [`protocols.md`](./protocols.md) §9.

### 11.1 $R_q$ element

- An element is a `vector<u64>` of exactly 1280 limbs in coefficient form (not NTT form).
- Coefficient $j$ ($0 \le j < 256$) occupies limbs $[5j, 5j+5)$, as little-endian 64-bit limbs.
- Every coefficient must be canonical, i.e. $< q$. The chain aborts on a non-canonical element (`pq_rq::E_BAD_ELEMENT`).
- $q$ is the ACE-PQPRF-v1 prime: the Proth prime $c \cdot 2^{264} + 1$ with $c = \texttt{0x4b95623e69f937}$ ($\log_2 q = 318.24$; frozen in `worker-components/pilvi/SPEC.md` §1.1).
- BCS(element) = `80 0a` (ULEB128 of 1280) ‖ 10240 bytes, for a total of 10242 bytes.
- Evaluation point $\beta_i = X^{16i}$ (a 32nd root of unity), with $i$ the 0-based index **within a committee**.

### 11.2 Openings, leaves, commitments

- **Opening for position $p$:** 55 elements $e_0..e_{53}$ (the rank-54 secret vector evaluated at the position's $\beta$), $e_{54}$ (the Π_LA mask $r$ at the same point), and a 32-byte salt $\gamma_p$. The chain fixes only the values below. The X-Wing plaintext that carries the opening (and $z$) point-to-point is specified in `worker-components/pilvi/SPEC.md` §11.5 (plaintext version 1), and the dealer's derivations (polynomials, mask, salts and the per-position X-Wing `eseed`, all from one dealing seed) in SPEC.md §11.3. The point-to-point message framing is §11.8 below.
- **Leaf:** $\text{leaf}_m$ = SHA3-256(BCS($e_m$)).
- **Commitment** (1851-byte preimage, the same in both modes):

```
c_p = SHA3-256( "ACE-PQVSS-v1/commit"   (19 B)
              ‖ session_addr            (32 B)
              ‖ u64 p                   (8 B)    global position, see 11.4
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

  Every element must be canonical. The test `test_z_hash_known_answer` pins a value: session `0x…dead`, $z$ = [`test_element(1)`, `test_element(2)`] gives `53cf608ea85d83735a2ecfd06f12eb53033bc58a7b6f3ea859b95de060b4c466` (20,536-byte preimage). The challenge (§11.3) depends only on the commitments, so a dealer computes $d_m$, then $z$, then `z_hash`, and submits all of them in one commit transaction.

### 11.3 Fiat–Shamir challenge

The two modes use different domains. Both are computed once, in `on_dealer_commit`.

```
single:  seed = SHA3-256( "ACE-PQVSS-v1/challenge" (22 B) ‖ session_addr ‖ c_0 ‖ … ‖ c_{n-1} )

dual:    seed = SHA3-256( "ACE-PQVSS-v1/dual-challenge" (27 B) ‖ session_addr
                        ‖ u64 n ‖ u64 n' ‖ u64 t ‖ u64 t'
                        ‖ c_0 ‖ … ‖ c_{n+n'-1} )          old segment first

d_m = u256 little-endian of SHA3-256( seed ‖ u64 m )   for m in 0..54;   d_54 = 1
```

$d_m < 2^{256} < q$, and the same scalar applies in every CRT slot. `challenge_scalars(session)` returns $d_0..d_{54}$. The test `test_dual_challenge_seed_format` pins the dual preimage.

### 11.4 Positions, $z$ layout and the relation check

| | Single (`new_session`) | Dual (`new_dual_session`) |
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

### 11.5 `pq_vss` on-chain state (BCS)

`get_session_bcs(session)` returns BCS of:

```rust
struct PqVssSession {
    dealer:               [u8; 32],
    share_holders:        Vec<[u8; 32]>,   // dual: old ++ new (n + n')
    threshold:            u64,             // dual: t of the old segment
    recipient_keys:       Vec<Option<[u8; 32]>>, // pinned pq_share_key per position: Some(epoch change) or None = no key (§11.7)
    state_code:           u8,              // 0 COMMIT, 2 ACK, 3 REVEAL, 4 SUCCESS, 5 FAILED, 6 CANCELLED (1 retired)
    deal_time_micros:     u64,             // commit time = ACK window start
    commitments:          Vec<Vec<u8>>,    // c_p, 32 B each
    ct_digests:           Vec<Vec<u8>>,
    challenge_seed:       Vec<u8>,         // 32 B once committed
    z_hash:               Vec<u8>,         // 32 B once committed
    share_holder_acks:    Vec<bool>,       // per position
    reveal_verified:      Vec<bool>,       // per position
}
```

A dual session also has `DualSegments { old_size: u64, new_threshold: u64 }`. It is read through the views `is_dual` and `dual_layout` (returns $(n, t, n', t')$). $z$ is on chain only after a reveal-path upload: `num_z_uploaded(session)` gives the count, and elements are read with `get_z_element(session, l)`. Revealed elements are read with `get_revealed_element(session, p, m)` and `get_revealed_salt(session, p)`. The RevealStore key is $p \cdot 50 + m$.

### 11.6 `pq_dkr` digest and on-chain state

The new-holder opening digest. **Normative definition: `worker-components/pilvi/SPEC.md` §10.5 (`pilvi::opening_digest`).** Only the Rust workers compute it. The chain treats it as an opaque 32-byte value and only compares digests for equality. It is restated here for convenience:

```
d_k = SHA3-256( "ACE-PQPRF-v1/DKR-X"   (18 B, ASCII)
              ‖ dkr_session_addr       (32 B, raw address bytes = its BCS)
              ‖ x_body )               (551,232 B)
```

- `x_body` is the pilvi **module-element body** of $x = \Delta(0)$ (SPEC.md §4): 54·256 canonical NTT-domain values, 319 bits each, little-endian bit-packed.
- `x_body` has no 3-byte wire header, and the preimage has no length prefixes.
- It is **not** the coefficient-form `pq_rq` encoding of §11.1.
- `on_new_holder_digest(new_holder, dkr_session, d_k)` requires exactly 32 bytes.
- Known answers live in pilvi's `test-fixtures/pilvi-dkr-c-kat-v1.json` (`cases[*].expected.digest_hex`, with `session_hex` = `00 01 … 1f`). The Move tests use arbitrary opaque digests, because Move does not own this encoding.

`pq_dkr::get_session_bcs(session)` returns BCS of:

```rust
struct PqDkrSession {
    caller:             [u8; 32],
    original_session:   [u8; 32],      // root pq_dkg = keypair_id
    previous_session:   [u8; 32],
    expected_usage:     u64,
    note:               String,
    current_nodes:      Vec<[u8; 32]>, // old committee = old segment of every dual session
    current_threshold:  u64,
    new_nodes:          Vec<[u8; 32]>, // new committee = new segment
    new_threshold:      u64,
    state_code:         u8,            // 0 START_VSSS, 1 VSS_IN_PROGRESS, 2 DONE, 3 FAIL, 4 AWAIT_DIGESTS
    vss_sessions:       Vec<[u8; 32]>, // [j] dealt by current_nodes[j]
    q_rho:              Vec<u64>,      // every successful dual session, ascending; empty until frozen, then ≥ n − f entries
    new_holder_digests: Vec<Vec<u8>>,  // empty until frozen, then n' entries (empty = not posted)
    agreed_digest:      Vec<u8>,       // 32 B once DONE
    epoch_change:       [u8; 32],      // the transition attempt's epoch-change id (§11.7)
    old_keys:           Vec<Option<[u8; 32]>>, // [j] pin of current_nodes[j] from the attempt's key set
    new_keys:           Vec<Option<[u8; 32]>>, // [k] pin of new_nodes[k]
    vss_start_micros:   u64,           // start of the dealing phase (move to VSS_IN_PROGRESS); 0 before
}
```

`pq_dkg::get_session_bcs(session)` likewise ends with `epoch_change: [u8; 32], worker_keys: Vec<Option<[u8; 32]>>, vss_start_micros: u64` after `qualified: Vec<bool>` (`worker_keys[i]` = pin of `workers[i]`; `qualified[j]`: session $j$ succeeded, at least $n - f$ of them once DONE). The dealing phase of either module ends at the latest at `vss_start_micros + pq_vss::dealing_phase_micros()` (protocols.md §9.3). A pin is `Some(epoch_change)` or `None` (no key). Both modules take the attempt's `pq_vss::KeySet` in `new_session` and create every VSS session with `pq_vss::new_session_with_pins` / `new_dual_session_with_pins` (old segment first) from these pins. `pq_dkg::cancel` / `pq_dkr::cancel` (creator only; `epoch_change` on FAILED) cancel every open VSS session and move the DKG/DKR to its FAIL state.

### 11.7 Per-epoch worker keys and epoch-change ids

- **Epoch-change id.** The address of the attempt's `epoch_change` session (32 B). Every attempt is a session of its own, so a retried transition has a new id; it is not the epoch number. `@0x0` means "none" in the views below. It is also the id of a node's bootstrap key, registered so that the node has some key before any PQ epoch change exists; no session has that address, so the bootstrap key is never pinned and never protected. `epoch_change` keeps the attempt's data in the `Attempt { involves_pq, start_micros, reshares_pq, key_set, failure }` resource next to its `Session`. Views: `requires_pq_keys(session)`, `awaiting_keys(session)`, `pq_needs_key(session, node)` (in `nxt_nodes`, or in `cur_nodes` and a PQ secret is reshared), `key_set_of(session) → (nodes, has_key)` (empty until AWAIT_KEYS ends), `failed(session)`, `failure_reason(session)` (0 none, 1 keys, 2 sub-session, 3 deadline), `deadlines_micros(session) → (AWAIT_KEYS deadline, overall deadline)`. Epoch-change `state_code`: 0 START_DKRS, 1 START_DKGS, 2 AWAIT_SUBSESSION_COMPLETION, 3 DONE, 4 AWAIT_KEYS, 5 FAILED.
- **`pq_share_key`** (`contracts/worker_config/sources/pq_share_key.move`). `register(worker, epoch_change, ek_bytes)` with `ek_bytes` = BCS(`pke::EncryptionKey`) = `02 | c0 09 | 1216 B` (1219 B, X-Wing only). A (worker, epoch change) pair can be registered once (`E_ALREADY_REGISTERED`, `0x10002`). A worker's keys are kept in registration order, at most 4: a registration that goes over prunes the oldest key whose epoch change is not protected (never the newest key; none if every older key is protected), so a worker may temporarily hold more than 4. The protected set is the view `protected_epoch_changes()` (`ProtectedEpochChanges` at `@ace`), written only through the `RetentionGuard` capability that `network` keeps in `PqRetentionGuard`; `@0x0` is never in it. Views: `has_key(worker)`, `has_key_for(worker, epoch_change)`, `latest_epoch_change(worker)`, `get_key` / `get_key_bcs(worker, epoch_change)`, `get_all_keys_bcs(worker)` (BCS `vector<ShareKey { epoch_change: address, ek: pke::EncryptionKey }>` in registration order).
- **PQ epoch changes in effect.** `PqEpochChanges { current, previous }` at the service account, written at DONE: `current` = the finished session's address (`@0x0` if the transition involved no PQ secret), `previous` = the old `current`. Clients must look up each worker's key for `current`, not the worker's latest key, which may already belong to the next transition. A FAILED attempt is rolled back by `network::touch` (event `EpochChangeAbandoned { epoch, session_addr, triggering_proposal_idx }`) and never recorded. Readers get both, and the status of the running epoch change, from `network::state_view_v1_bcs()` (§7).
- **Pins.** `pq_vss::KeySet { epoch_change, nodes, has_key }` is built by `key_set_snapshot(epoch_change, nodes)` (`@0x0` is rejected): `has_key[i]` is whether `nodes[i]` has a key registered for exactly `epoch_change`. `key_set_pins(set, holders)` maps holders to pins: `Some(epoch_change)` for a holder with a key, `None` otherwise (also for holders not in the set). A pin is BCS `00` (`None`) or `01 ‖ 32 B` (`Some`). A `None` position gets no ciphertext (the dealer commits an all-zero `ct_digest`, which the chain ignores) and cannot ACK (`E_NO_KEY_PINNED`, `0x30012` via `error::invalid_state(18)`); it is served by the reveal path. Wrong pin count: `E_INVALID_PINS` (`0x10013`).
- **Key derivation** (off chain, [`protocols.md`](./protocols.md) §9.5): `epoch_seed` is 32 random bytes persisted in the state store under the epoch change its key is registered for; the X-Wing key pair is `keygen_from_seed(KDF(epoch_seed, "xwing-epoch-dk"))`. The dealing seed of VSS session `s` (32 raw address bytes) is `KDF(epoch_seed, s)` for a DKG dealer (seed of the session's `epoch_change`) and `KDF(dkr_seed, s)` for a DKR dealer, where `dkr_seed` is 32 random bytes per attempt, persisted under the DKR's old epoch change (the `epoch_change` of `previous_session`) before the first dual dealing is committed. `KDF` is `vss_common::crypto::kdf`.

### 11.8 Point-to-point PQ messages (pulled by the recipient)

Recipients pull; nothing is pushed (protocols.md §9.6). One route per node: `POST {responder's worker_config endpoint}/pq/v1/fetch`, request body = BCS `SignedPullRequest`, `application/octet-stream`, ≤ 1 KiB (larger bodies get 413). The response body is the BCS item, ≤ 4 MiB (the requester stops reading beyond that). Handlers forward the route to their maintainer.

| Status | Meaning | Requester |
|---|---|---|
| 200 | the item (`DealingMsg` or `OpeningMsg`) | verify, store, then ACK |
| 400 | malformed, wrong version or kind, addressed to another responder, or the responder has no such role (not the dealer / not an old holder) | retry with backoff |
| 403 | bad signature, unknown account, or the requester does not hold `requester_pos` in the session | retry with backoff |
| 429 | per-requester rate limit | retry with backoff |
| 503 | not ready (commit or `Q_ρ` not visible yet, dealing not loaded after a restart, a `Q_ρ` contribution missing) or busy | retry with backoff |
| 410 | never: the session is over, the position has no key, the attempt FAILED, the opening is withheld, or the old share is erased | stop asking for this item |
| 500 | local failure | retry with backoff |

```rust
struct PullRequest {
    version: u8,              // 1
    kind: u8,                 // 0 = dealing, 1 = masked opening
    session: [u8; 32],        // dealing: the pq_vss session; opening: the pq_dkr session
    requester: [u8; 32],
    requester_pos: u64,       // dealing: global position in the VSS session (dual: old segment first);
                              // opening: new-committee index k
    responder: [u8; 32],      // the node asked (the dealer, or old holder i); any other node answers 400
}
struct SignedPullRequest {
    request: PullRequest,
    requester_pk: Vec<u8>,    // 32 B Ed25519
    sig: Vec<u8>,             // 64 B
}
//   sig = Ed25519 by the requester's account key over
//         "ACE-PQ-PULL-v1" ‖ session ‖ u64 requester_pos ‖ SHA3-256(BCS(request))
//   served only if SHA3-256(requester_pk ‖ 0x00) is the requester's on-chain authentication key, and
//     dealing: responder = dealer, share_holders[requester_pos] = requester, state RECIPIENT_ACK or DEALER_REVEAL,
//              recipient_keys[requester_pos] is Some;
//     opening: responder = current_nodes[i], new_nodes[requester_pos] = requester, Q_rho frozen,
//              new_keys[requester_pos] is Some, responder still holds its old share,
//              and position i ACKed at least f + 1 of the Q_rho sessions (protocols.md §9.4 step 3)
//   rate-limited per requester (token bucket; default 120 at once, 4 per second)

struct DealingMsg { version: u8 /* 1 */, vss_session: [u8; 32], position: u64, ct: Vec<u8> }
//   ct = BCS(pke::Ciphertext::XWing) to the position's pinned key, AD = "ACE-PQVSS-v1/dealing-ct" ‖ vss_session ‖ u64 position,
//        derandomized with the dealing's eseed (pilvi SPEC.md §11.3), so a restarted dealer serves the same bytes;
//        the plaintext carries the opening and z (pilvi SPEC.md §11.5)
//   accepted only if (vss_session, position) is what was asked and SHA3-256(ct) equals the on-chain ct_digests[position]

struct OpeningMsg {
    version: u8 /* 1 */, dkr_session: [u8; 32], sender: [u8; 32], sender_pos: u64,
    recipient: [u8; 32], recipient_pos: u64, recipient_epoch_change: [u8; 32],
    ct: Vec<u8>, sender_pk: Vec<u8> /* 32 B Ed25519 */, sig: Vec<u8> /* 64 B */,
}
//   ct  = BCS(pke::Ciphertext::XWing) of the pilvi masked opening (wire kind 0x03) to the recipient's key
//         for `recipient_epoch_change` (its pin in the attempt's key set, `new_keys[k]`),
//         AD = "ACE-PQ-DKR-OPENING-v1/ct" ‖ dkr_session ‖ u64 sender_pos ‖ u64 recipient_pos
//   sig = Ed25519 by the sender's account key over
//         "ACE-PQ-DKR-OPENING-v1" ‖ dkr_session ‖ u64 sender_pos ‖ recipient ‖ SHA3-256(ct)
//   accepted only if (dkr_session, sender_pos, recipient, recipient_pos) is what was asked,
//   SHA3-256(sender_pk ‖ 0x00) is the sender's on-chain authentication key,
//   sender = current_nodes[sender_pos], recipient = new_nodes[recipient_pos] = this node,
//   and recipient_epoch_change equals that pin
```

Source: `worker-components/network-node/src/pq/wire.rs` (`pull_signing_message`, `opening_signing_message`, `opening_ad`), `pq/transport.rs` (route, status codes, limits) and `pq/keys.rs` (`dealing_ad`).

### 11.9 Epoch decryption keys in the maintainer's `/secrets` snapshot

`GET /secrets` (maintainer → handler, private channel) returns `{"schema":"v1","shares":[…]}`. With a state store, a maintainer adds `"pq_epoch_keys":[{"epoch_change":"0x<64 hex>","xwing_dk_hex":"0x<64 hex>"}]`: the 32-byte X-Wing decapsulation key of this worker's key for `pq_current_epoch_change` of `network::state_view_v1_bcs()`, then the one for `pq_previous_epoch_change` while the previous epoch change is still retained (buffer window). The order is meaningful: the request path tries the keys in it, current first. The field is omitted when empty; handlers read an absent field as "no PQ keys", and older handlers ignore it. Handler-side accessors: `Snapshot::pq_epoch_dk(epoch_change)` and `Snapshot::pq_epoch_changes()` (`worker-components/network-node/src/secrets.rs`).

**PQ shares.** The same maintainer also lists the PQ shares it holds under those two epoch changes, for the `PqPrf` request path (§2.9), as `"pq_shares":[{"keypair_id":"0x<64 hex>","epoch_change":"0x<64 hex>","slot":<u8>,"expected_usage":<u64>,"sha3_256":"0x<64 hex>"}]` (omitted when empty). A share is ≈ 538 KiB and never changes under a given `(keypair_id, epoch_change)`, so the snapshot carries only its digest. The handler fetches the body once per `(keypair_id, epoch_change, sha3_256)` from `GET {maintainer_url}/pq-share/<keypair_id>/<epoch_change>` (both `0x` + 64 hex, e.g. `/secrets/pq-share/0x…/0x…`): `200` with the pilvi share wire bytes (SPEC.md §4, kind `0x01`, 551,235 B, `application/octet-stream`), or `404` (also for an id that is not 64 hex digits). The handler rejects a body whose SHA3-256 or header slot does not match the listing, and caches parsed shares until they leave the listing. `slot` is the share's committee slot (0-based); `expected_usage` is the secret's on-chain usage mask (16 for every PQ secret).
