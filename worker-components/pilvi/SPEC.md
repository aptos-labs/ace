# ACE-PQPRF-v1: frozen conventions for the Pilvi dPRF

This document freezes every convention an independent implementation needs to interoperate
with this crate: the TypeScript SDK (`ts-sdk/src/pilvi`), and any future rewrite. It covers the field, the
NTT, input hashing, rounding, output encoding, the KDF, wire formats and robust decoding, plus
the DKR Option C resharing math (§10) and the `pq_vss` Π_LA dealing (§11).

The scheme itself is Pilvi Fig. 7 (Cini–Lai–Woo, ePrint 2025/1691), with the parameters of §1.
§9 lists where this document interprets or departs from the paper.

- **Version string:** `ACE-PQPRF-v1`. Any change to anything below requires a new version
  string, new domain separators and a new wire version byte.
- **Revision (Dec 2026, before any deployment).** The prime `q` (§1.1) and with it `ψ` (§1.2)
  were replaced, because the earlier provisional prime was 0.031 bits below the
  `log2 q ≥ 318.231` bound of §1.1. Nothing had been deployed, so the version string, the
  domain separators and the wire version byte stay `ACE-PQPRF-v1` / `0x01`, and every KAT file
  was regenerated in place. Also before deployment, the DKR masked opening (§10) changed sign:
  old holders now open `s_i + ρ_i` (secret plus mask, `x = r + ρ`) instead of `ρ_i − s_i`, and
  new holders set `s'_k = x − Σ b`. Only the values in `pilvi-dkr-c-kat-v1.json` changed; it
  was regenerated in place. Also before deployment, the module rank (§1) changed 49 → 54
  (lattice dimension 12,544 → 13,824) to absorb the adaptive-corruption guessing loss: the
  static lattice target became `128 + log2 C(20, 6) ≈ 143.2` bits so that one epoch stays at
  ≥ 128 bits under adaptive corruption (§1.1). `q`, `p`, `u`, `ξ` and the noise are unchanged.
  Every rank-dependent size moved with it (§4, §11), the secret usage was renamed to
  `PILVI_DPRF_13824_Q318` (same numeric IDs), and all rank-dependent KATs were regenerated in
  place. Everything else is unchanged.
- **Known-answer vectors:** `test-fixtures/pilvi-dprf-kat-v1.json` (§7).
- **Independent reference:** `scripts/kat_reference.py` re-derives every vector from this document
  alone, using plain big integers and no code shared with the Rust crate.

Notation:
- All integers are unsigned unless stated otherwise.
- `a mod m` is the representative in `[0, m)`.
- "LE" means little-endian.
- `brv8(j)` reverses the 8 bits of `j ∈ [0, 256)`.

---

## 1. Algebra and parameters

| Symbol | Value |
|---|---|
| ring | `R_q = Z_q[X]/(X^256 + 1)`. `ζ_512` is identified with `X`. `φ = 256` |
| module rank `n` | 54 (lattice dimension `n·φ = 13,824`) |
| `q` | see §1.1, `log2 q = 318.2400…` |
| `p` | `2^95` |
| `u` | 2 |
| `K` | 32. Evaluation points are `ζ_32^i = X^{16 i}` |
| `ξ` | 8, fixed for all `t` |
| committee | `1 ≤ n_c ≤ 20`, `f = ⌊(n_c − 1)/3⌋`, `t = f + 1 ≤ 7` |

**Module rank.** The rank is sized by the lattice-estimator cost (MATZOV model, every attack
except BKW) against a **static** target of `128 + log2 C(20, 6) = 143.24` bits:
- Under adaptive corruption within one epoch, a reduction that guesses the corrupted `f`-subset
  up front loses at most a factor `C(n_c, f) ≤ C(20, 6) = 2^15.24`, so one epoch keeps ≥ 128
  bits. This is an argument, not yet a written proof.
- Only the LWE step pays this factor. The statistical term (§1.1) bounds a bad event that does
  not depend on who is corrupted, so `q`, `p`, `u`, `ξ` and the noise are unchanged.
- Rank 53 is the minimum (145.63 bits). Rank 54 (148.49 bits) adds one rank of margin.
- Not covered: the DKR window, when two committees hold shares at once, and corruption across
  epochs.

### 1.1 The prime q

```
q = c · 2^264 + 1
c = 0x4b95623e69f937 = 21274872439765303
    the least odd c ≥ c_0 for which q is prime, where
    c_0 = ⌈2^54.24⌉ = 0x4b95623e69f92e  (the least integer with c_0^25 ≥ 2^1356)

q = 630646253582802659741402643514281393121333538491601957180938082073745205016810583546044400795649
  = 0x4b95623e69f937000000000000000000000000000000000000000000000000000000000000000001
LE 64-bit limbs: [0x0000000000000001, 0, 0, 0, 0x4b95623e69f93700]
log2 q = 318.2400…        q − 1 = c · 2^264 with c odd: 2-adicity 264
```

**How it was chosen.**
- **Lower bound.** The statistical term of the security proof (Pilvi Thm 6) must stay at most
  `2^−128` over `Q = 2^48` queries. That requires `log2 q ≥ 318.231`. `c ≥ 2^54.24` gives
  `q > 2^318.24`.
  - The earlier provisional prime `0x4984461aeb99d3·2^264 + 0xf001` (`log2 q = 318.2000`) was
    0.031 bits short (statistical term `2^−127.97`). It is replaced.
  - The lattice estimate moves by about −0.04 bits (about 0.43 bits of security per bit of
    `log2 q`; 133.67 bits at rank 49 with this prime, against 133.70 with the old one).
- **Upper bound.** `3q < 2^320` (`log2 3q = 319.825`) for the §2.3 sampler, and `q < 2^319`
  so that `2q < 2^320` in the 5-limb arithmetic. So `log2 q < 318.4` holds with room.
- **2-adicity 264 (`d = 1`, `c` odd).** `Z_q^*` contains roots of unity of every order `2^k`,
  `k ≤ 264`.
  - The PRF itself only needs `q ≡ 1 (mod 512)`: `Z_q` then contains a primitive 512-th root
    of unity, so the negacyclic NTT over `X^256 + 1` splits completely (§1.2).
  - The large 2-adicity is deliberate: it keeps `F_q` FFT-friendly for future hash-based proofs
    (FRI, STIR, WHIR) of correct partials.
  - Also `q ≡ 2 (mod 3)`, so `gcd(3, q − 1) = 1`.
- **Sparse.** The three middle 64-bit limbs are zero and the low limb is 1, so
  `−q^{−1} mod 2^64 = 2^64 − 1`. This keeps Montgomery reduction cheap. Special-form moduli have
  no known effect on (M)LWE/LWR hardness: Kyber and Dilithium use special primes too.
- **Primality is proven.** `q = c·2^264 + 1` with `c` odd and `c < 2^264` is a Proth number.
  By Proth's theorem it is prime iff some `a` has `a^((q−1)/2) ≡ −1 (mod q)`, and `a = 3` is
  such a witness.
  - That single modular exponentiation is a complete, deterministic proof. The unit test
    `field::tests::constants_are_consistent` and `scripts/derive_params.py` both check it.
  - Cross-checks: Baillie–PSW (64 Miller–Rabin bases plus a strong Lucas test) in
    `derive_params.py`, and Sage 10.7 `is_prime(q)` (PARI, proven) and PARI `isprime(q, 2)`
    (APRCL), both true.
- **Reproducible.** The rule has no free parameters. Run `python3 scripts/derive_params.py`:
  it rejects 4 smaller odd `c` (three have a small factor, one fails the Euler test) and prints
  every derived constant, including those hard-coded in `field.rs` and in the Move module
  `ace::pq_rq` (`Q0..Q4`, `MU0..MU5`).

### 1.2 NTT domain

- `ψ = 3^((q−1)/512) mod q`, where 3 is the least quadratic non-residue mod q (2 is a residue
  because `q ≡ 1 mod 8`). `ψ` is a primitive 512-th root of unity (`ψ^256 = −1`).
  `ψ = 0xbfce273c3fe4f172b037cbe48ec18735c1cdfbaee3c15a50d0654ac2fec56b54e4c5fdbb0902134`.
- The NTT of `a = Σ_m a_m X^m ∈ R_q` is the vector `â ∈ Z_q^256` with

  ```
  â[j] = a(ψ^{e_j}) = Σ_m a_m ψ^{e_j·m}   (mod q),    e_j = 2·brv8(j) + 1.
  ```

  This is the bit-reversed output order of the standard Cooley–Tukey negacyclic NTT
  (Kyber/Dilithium style). The inverse is `a_m = 256^{−1} Σ_j â[j] ψ^{−e_j·m}`.
- **Shares and the hashed input are held in the NTT domain.** Products in `R_q` are
  slot-wise products of NTT vectors.

### 1.3 Evaluation points

- Committee slot `i ∈ [0, 20)` (0-based) uses the point `ζ_32^i = X^{16 i} ∈ R`.
- In NTT slot `j` this point takes the value `ψ^{16·i·e_j} = ζ_32^{(i·e_j) mod 32}`, where
  `ζ_32 = ψ^16`.
- Shamir over `R_q` is therefore 256 independent Shamir instances over `Z_q`, one per NTT
  slot.

---

## 2. Input hash `H(x) → y ∈ R_q^54`

### 2.1 XOF

```
stream = SHAKE256("ACE-PQPRF-v1/H" ‖ x)
```

- The domain separator is the 14 ASCII bytes `ACE-PQPRF-v1/H`.
- `x` is the raw derivation input bytes, with no length prefix. The separator has a fixed
  length and `x` is the whole suffix, so the encoding is injective.

### 2.2 Order: sampled directly in the NTT domain

- The sampler (§2.3) produces 54·256 elements of `Z_q`. They are assigned in this order:
  ring element `k = 0..53` (outer loop), then NTT slot `j = 0..255` (inner loop), to `ŷ_k[j]`.
- `ŷ_k` is the NTT (§1.2) of the `k`-th component `y_k` of `y`. Implementations never need
  `y` in the coefficient domain.
- **Why the NTT domain.** The NTT is a bijection of `Z_q^256`. Uniform `ŷ` is therefore
  exactly uniform `y`, which is the distribution the PRF needs. Sampling
  in the NTT domain saves 54 forward NTTs per request, about half of the worker's cost
  (as in Kyber's matrix `A`).

### 2.3 Rejection sampling

- Read the stream in consecutive 40-byte chunks.
- For each chunk, let `v` be the chunk read as a **little-endian** 320-bit integer.
  - If `v < 3q`, **accept** and output `v mod q`.
  - Otherwise **reject**: discard the chunk and continue with the next one.
- Chunks are never split or reused.
- Every residue has exactly three preimages in `[0, 3q)`, so accepted outputs are exactly
  uniform.
- The acceptance rate is `3q/2^320 ≈ 0.886`. A typical `H(x)` squeezes about 610 KiB.

---

## 3. Evaluation, rounding and output

General rounding `⌊a⌉_m` from `Z_M` to `Z_m` means `floor(a·m/M + 1/2) mod m`, applied to
the canonical lift `a ∈ [0, M)`. The exact integer formulas below are normative.

### 3.1 Partial evaluation `ParEval(s_i, y) = ⌊s_iᵀ y⌉_p`

- Compute `z = Σ_k s_{i,k} · y_k ∈ R_q`, i.e. `ẑ[j] = Σ_k ŝ_{i,k}[j] · ŷ_k[j]`, then invert the NTT.
- For each coefficient `z_m ∈ [0, q)`:

  ```
  c_m = floor((z_m · 2^95 + (q − 1)/2) / q)  mod 2^95
  ```

- **Ties cannot occur.** `z·2^95/q` would need to equal `h + 1/2`, i.e.
  `2^96·z = (2h+1)·q`. The left side is even and the right side is odd. Round-half-up and
  round-half-down therefore agree.
- **The lift does not matter.** Replacing `z_m` by `z_m − q` (a centered lift) shifts
  `z_m·2^95/q` by exactly `−2^95 ≡ 0 (mod p)`. The result mod `p` is the same for any
  representative.
- **Wraparound.** Values `z_m > q − q/2^96` round to `2^95`, which is reduced to `0`.
  So `c_m ∈ [0, 2^95)` always.

### 3.2 The PRF value `⌊ξ · rᵀ y⌉_u`

This is the normative definition, computable only from the root key (test dealer, §6):

```
z = rᵀ y ∈ R_q,  for each coefficient: b_m = floor((2·((8·z_m) mod q) + (q − 1)/2) / q)  mod 2
```

- No ties occur (`q` is odd).
- `b_m = 1` iff `(8·z_m mod q) ∈ [q/4, 3q/4)`, approximately.

### 3.3 Reconstruction `Rec(T, (c_i)_{i∈T}) = ⌊ Σ_{i∈T} ξλ_i(T) · c_i mod p ⌉_u`

This reduces mod `p`, not mod `q` as Pilvi Fig. 7 writes (§9 item 4).

1. **Lagrange coefficients at 0** for the points `ζ_32^i`, `i ∈ T`:
   `λ_i(T) = Π_{k∈T, k≠i} 1 / (1 − ζ_32^{(i−k) mod 32})`.
2. **Integral form.** They lie in `Q(ζ_32)`. Write `Y = ζ_32 = X^16`, with `Y^16 = −1`. For
   `1 ≤ d < 32`:
   ```
   D[d] = 2 / (1 − Y^d) = Σ_{k=0}^{h−1} Y^{d·k},   h = 16 / 2^{v2(d)}
   ```
   - This holds because `(1 − Y^d)·Σ_{k<h} Y^{dk} = 1 − Y^{dh} = 1 − (−1) = 2`.
   - Each `D[d] ∈ Z[Y]` has coefficients in `{−1, 0, 1}` after reducing with `Y^16 = −1`.
   - Then:
     ```
     ξλ_i(T) = 8 · Π_{k∈T, k≠i} D[(i − k) mod 32]  /  2^{|T|−1}
     ```
3. **Exactness.** The division by `2^{|T|−1−3}` is exact (`ξλ_i(T) ∈ Z[Y]`) for every
   `T ⊆ Z_32` with `|T| ≤ 8`. The 2-adic deficit of `λ_i` is `Σ_{k≠i} 2^{v2(i−k)−4}`. The
   worst 7 neighbours give `1 + ½ + ½ + 4·¼ = 3 = log2 ξ`. v1 caps `|T| ≤ 7`.
4. **Coefficients.** Let `ℓ_{i,m}` (`m < 16`) be the integer coefficients of
   `ξλ_i(T) = Σ_m ℓ_{i,m} Y^m = Σ_m ℓ_{i,m} X^{16m}`, reduced mod `2^95`.
5. **Combine.** Compute `w = Σ_{i∈T} ξλ_i(T) · c_i` in `Z_{2^95}[X]/(X^256 + 1)`. That is,
   `X^{16m} · c` shifts coefficient `j` to `j + 16m`, and negates it when it wraps past 255.
6. **Final rounding** `⌊·⌉_u` from `Z_p` to `Z_2`. Ties do exist here (`w = 2^93·odd`), and
   they round half up:
   ```
   b_m = ((w_m + 2^93) mod 2^95) >> 94
   ```
   So `[0, 2^93) → 0`, `[2^93, 3·2^93) → 1` and `[3·2^93, 2^95) → 0` (the wrap).
7. **Agreement.** For honest partials, `Rec` equals the direct value of §3.2 for every
   t-subset `T`, except with probability ≤ `2^−64` (Pilvi Thm 5; the §1 parameters are chosen
   for this bound).

### 3.4 Bit order of the 256-bit PRF value

- Coefficient bit `b_m` (`m = 0..255`) is bit `m mod 8` (LSB = bit 0) of byte `⌊m/8⌋`.
- So `prf_value[0] = b_0 + 2·b_1 + … + 128·b_7`.

### 3.5 Output KDF

```
out = SHA3-256("ACE-PQPRF-v1/KDF" ‖ prf_value ‖ x)        (32 bytes)
```

- The separator is the 16 ASCII bytes `ACE-PQPRF-v1/KDF`.
- `prf_value` is the 32 bytes of §3.4.
- `x` is the same raw input bytes as in §2.1.
- No length prefix: the first two fields have fixed lengths.

---

## 4. Wire formats (version 0x01)

Every object starts with a 3-byte header:

| byte | meaning |
|---|---|
| 0 | wire version, `0x01` (= ACE-PQPRF-v1: this q, ψ, NTT order, rank, p) |
| 1 | kind: `0x01` share, `0x02` partial, `0x03` DKR masked opening (§10.2) |
| 2 | committee slot index `i`, `0 ≤ i < 20` |

**Body bit-packing.**
- The body is one little-endian bit stream: bit `b` of element `e` (width `w`) is stream
  bit `e·w + b`, and stream bit `s` is bit `s mod 8` of body byte `⌊s/8⌋`.
- Neither body has padding: `54·256·319` and `256·95` are both multiples of 8.

| object | body | total |
|---|---|---|
| **Share** | 54·256 elements, 319 bits each. Ring element `k` outer, NTT slot `j` inner. Each element is the **canonical** integer `ŝ_{i,k}[j] ∈ [0, q)` (not a Montgomery form). Body 551,232 B | **551,235 B** (538.3 KiB) |
| **Partial** | 256 coefficients `c_m ∈ [0, 2^95)`, 95 bits each, `m = 0..255`. Body **3040 B** | **3043 B** |
| **Masked opening** | Same body as a share (the value `y_i ∈ R_q^54`, §10.2). Index = old committee slot | **551,235 B** |

The share body (54·256 canonical NTT-domain elements, 319 bits each, 551,232 B, no header) is
also called the **module-element body**. §10.5 hashes it on its own.

**Decoders MUST reject:**
- a wrong total length;
- an unknown version;
- a wrong kind;
- `i ≥ 20`;
- any share or masked-opening element `≥ q`.

Every 3040-byte partial body is valid.

**Index binding.** A partial's header index is the worker's own committee slot. A client
MUST check that it matches the slot of the worker whose (authenticated, X-Wing-encrypted)
channel delivered it, before passing it to decoding.

Serialized shares are secret material. This crate returns them in a zeroize-on-drop buffer.

---

## 5. Robust decoding

**Rule.** Given responses from distinct slots of a committee `(n_c, t, f)` with
`n_c ≥ t + 2f`, output `V` iff there is a set `S` of at least `t + f` responders such that
**every** t-subset of `S` reconstructs (§3.3) to `V`.

- **Soundness.** `S` contains ≥ `t` honest responders. An all-honest t-subset yields the true
  value, and all t-subsets of `S` agree with it. So the accepted `V` does not depend on which
  `S` is found.
- **Completeness.** If ≥ `t + f` honest responses are present, the set of honest responders
  satisfies the rule.

**Algorithm (normative behaviour, reference order).**
- Enumerate the `(t+f)`-subsets `S` of the responses in lexicographic order of response
  position. Responses are listed in arrival order.
- For each `S`, check all `C(t+f, t)` t-subsets and stop at the first disagreement. Values of
  t-subsets are memoized.
- Return the common value of the first `S` that passes. Return `NoConsistentSet` if none
  passes, and `NotEnoughResponses` if fewer than `t + f` responses are given.
- Searching only sets of size exactly `t + f` is complete: any larger valid `S` has valid
  `(t+f)`-subsets.

**Not allowed.** Accepting `V` because "a few" t-subsets agree (an
"optimistic path") does not ensure that an all-honest subset was checked. It is **unsound**
and is not implemented.

**Cost.** The honest case costs `C(t+f, t)` reconstructions: 3, 35 and 1716 at
`(n_c, t, f) = (4,2,1), (10,4,3), (20,7,6)`. Under faults the cost is at most
`C(m, t)` distinct reconstructions for `m` responses.

---

## 6. Test-only deterministic dealer

This dealer is for KATs only. Production shares come from DKG/DKR.

1. Squeeze `SHAKE256("ACE-PQPRF-v1/TEST-DEALER" ‖ seed)`.
2. Rejection-sample it exactly as §2.3. The resulting element stream gives the canonical
   NTT-domain coefficients of `a_0 = r, a_1, …, a_{t−1} ∈ R_q^54`, in that order. Within
   each `a_d`: element `k` outer, slot `j` inner.
3. The share of slot `i` is `s_i = Σ_{d<t} a_d · (X^{16 i})^d`. Per NTT slot `j`:
   `ŝ_{i,k}[j] = Σ_d â_{d,k}[j] · ζ_32^{(i·e_j·d) mod 32}`.

---

## 7. Known-answer vectors

`test-fixtures/pilvi-dprf-kat-v1.json` contains:
- `params`: `q`, `ψ`, sizes and domain separators.
- `hash_input`: for 3 inputs, selected `ŷ` elements and the SHA3-256 of all 54·256 elements,
  each as 40-byte LE, in §2.2 order.
- `rounding`: §3.1 `q→p`, §3.2 direct `q→u` and §3.3 `p→u` vectors. They include the `0`,
  `q−1` and `(q±1)/2` edges, rounding boundaries and ties.
- `xi_lambda`: `ℓ_{i,m} mod 2^95` for several sets, including the worst-case set
  `{0,16,8,24,4,12,20}`.
- `end_to_end`, for `(n_c, t) = (4,2)` and `(10,4)` with the §6 dealer:
  - SHA3-256 of each serialized share;
  - every serialized partial;
  - two subset reconstructions;
  - the PRF value (equal to the direct value);
  - the KDF output.
- `robust_decode`: responses in arrival order with junk partials and the expected value or
  error.

Regenerate the fixture with `cargo test -p pilvi regenerate_kat_fixture -- --ignored`, but
only together with a version bump. Verify it independently with
`python3 worker-components/pilvi/scripts/kat_reference.py`.

All three KAT files (this one, §10.6 and §11.7) were regenerated in place in Dec 2026 for the
§1.1 prime, and again for the module rank 54 (§1), with the same cases, before anything was
deployed (see the revision note at the top). They supersede every earlier copy.

The DKR Option C vectors are in a separate file, `test-fixtures/pilvi-dkr-c-kat-v1.json`
(§10.6). The same script checks them. The `pq_vss` dealing vectors are in
`test-fixtures/pq-vss-dealing-kat-v1.json` (§11.7), checked by `scripts/vss_reference.py`.

---

## 8. Implementation notes (non-normative)

- **Representation.**
  - Shares: NTT domain, Montgomery form `a·2^320 mod q`.
  - `ŷ`: raw canonical integers.
  - A Montgomery product of the two is then the canonical product, and the INTT (Montgomery
    twiddles) preserves this, so ParEval needs no domain conversions.
- **Constant time.** Everything that touches share data runs without secret-dependent
  branches or memory indices:
  - field arithmetic, with masked conditional subtraction;
  - the NTT and the inner product;
  - Barrett rounding, which uses one masked correction and is proven sufficient in
    `ring.rs`;
  - share (de)serialization.

  The rejection sampler branches only on public XOF output. Reconstruction uses
  data-independent `u128` arithmetic, and PRF values compare in constant time.
- **Zeroization.** These are zeroized on drop or after use:
  - shares, partials and PRF values;
  - the test root key;
  - DKR dual polynomials and opened values `x`;
  - `pq_vss` dealings (dealing seed and all openings), openings, reveal-call arguments, and the
    secret coefficients and mask while a dealing is computed;
  - intermediate accumulators;
  - serialized-share buffers.

---

## 9. Interpretations and deviations

1. **Prime.** The parameters need a sparse 5-limb prime `q ≡ 1 mod 512` with
   `318.24 ≤ log2 q < 318.4` (§1.1). v1 fixes the rule-based Proth prime of §1.1, which meets
   this and additionally has 2-adicity 264 (for future hash-based proofs).
2. **H in the NTT domain.** The input hash must give `y` uniform per coefficient. v1 samples
   uniformly per NTT slot. The distribution is identical (§2.2), and this halves the worker's cost.
3. **Optimistic decoding path.** Accepting a value once a few t-subsets agree is unsound, so it
   is dropped (§5). The full rule is implemented with a search over responder sets.
4. **Rec mod p.** Pilvi Fig. 7 writes `Rec` with "mod `q`", but the partials live in `R_p`.
   v1 reduces mod `p`.
   - `ξλ_i ∈ Z[X^16]` has 16 nonzero coefficients.
   - Rec needs no `q` arithmetic at all.
   - `ξ = 8` is valid for **every** subset of the 32 points with `|T| ≤ 8`, not only for the
     "first t points".
5. **Sizes.**
   - A share serializes to 551,235 B, not the ≈ 537 KiB that `54·256·log2 q` bits would take:
     element-wise 319-bit packing cannot reach the fractional 318.24 bits.
   - A partial is a 3040 B body plus a 3 B header.
6. **Parameter checks.**
   - Decoding requires `1 ≤ t ≤ 7`, `n_c ≤ 20` and `n_c ≥ t + 2f`.
   - Committee slot indices are `< 20`, even though `K = 32` points exist.

---

## 10. DKR Option C: mask-and-open resharing (off-chain math)

**Status.** This section freezes the off-chain math and encodings of mask-and-open resharing,
the DKR used for PQ secrets (protocol: `docs/auditor/protocols.md` §6.4).

**Out of scope here:**
- the joint-code Π_LA dealing, which is §11;
- the contracts;
- worker wiring.

**Notation.**
- The old committee is `(n, t, f)` and the new one `(n', t', f')`, both derived as in §1.
- Each committee indexes its slots from 0 on its own, and slot `i` of either committee uses the
  point `β_i = X^{16 i}` (§1.3).
- The secret `r ∈ R_q^54` is shared on the old committee by `S` (degree `≤ t−1`, `S(0) = r`):
  old holder `i` holds `s_i = S(β_i)`.
- `Q_ρ` is the set of dual dealings that succeeded, as fixed on chain by `pq_dkr` (every
  dealing that succeeded by the end of its dealing phase, at least `n − f`). It holds at least
  `f + 1 = t` honest dealers. The math here is generic in `|Q_ρ|`; it needs at least one honest
  dealer in `Q_ρ`.

### 10.1 Dual dealing

1. Dealer `j` samples `t + t' − 1` uniform elements of `R_q^54`, in the **coefficient layout**
   `[c_0, a_1, …, a_{t−1}, b_1, …, b_{t'−1}]`.
2. These define
   ```
   a_j(Z) = c_0 + Σ_{d=1}^{t−1} a_d Z^d      (toward the old committee)
   b_j(Z) = c_0 + Σ_{d=1}^{t'−1} b_d Z^d     (toward the new committee)
   ```
   so `a_j(0) = b_j(0) = c_0 = ρ_j`.
3. Old slot `i` receives `a_j(β_i)` and new slot `k` receives `b_j(β_k)`.
   - Values are held in the NTT domain.
   - Per NTT slot `j'`: `F(β_i)^[j'] = Σ_d F̂_d[j'] · ζ_32^{(i·e_{j'}·d) mod 32}` (as in §6).
4. **Seeded variant** (normative, used by the KATs):
   - Squeeze `SHAKE256("ACE-PQPRF-v1/DKR-DUAL-DEAL" ‖ seed)` and rejection-sample it as in §2.3.
   - The resulting stream gives the canonical NTT-domain coefficients in layout order. Within
     each coefficient: ring element `k` outer, NTT slot `j` inner.
   - The seed must be secret. It lets a dealer regenerate its dealing byte-identically after a
     restart.
   - The CSPRNG variant (`DualPolynomial::random`, non-normative) applies the same rule to
     random bytes.
5. **On-chain form.** `DualPolynomial::coefficients_pq_rq()` exports every coefficient in the
   `pq_rq` wire form:
   - coefficient domain, i.e. the INTT (§1.2) of the NTT vector;
   - per ring element, 256 coefficients × 5 little-endian u64 limbs, canonical.

   Evaluating the exported coefficients by `pq_rq::eval_at_root` semantics (signed rotations by
   `X^{16·i·d}`) reproduces `a_j(β_i)` and `b_j(β_k)`. A unit test checks this.

### 10.2 Masked opening (old holder `i`)

- `ρ_i = Σ_{j∈Q_ρ} a_j(β_i)`, then `y_i = s_i + ρ_i`, both elementwise mod `q` in `R_q^54`.
  The old holder adds its share of the mask to its share, so the `y_i` lie on `Δ = S + A`
  (with `A = Σ_{j∈Q_ρ} a_j`) and open the masked secret `Δ(0) = r + ρ`.
- `y_i` is old holder `i`'s aggregate share in the `pq_recon` session (`docs/auditor/protocols.md`
  §6.4): the other old holders pull it, signed, as a **masked opening**: wire kind `0x03`,
  header index `i`, and the module-element body of `y_i` (§4). That is 551,235 B.
- `y_i` hides `s_i` only while some `a_j(β_i)` in the sum, from an honest dealer, is unknown to
  the adversary. A public reveal of position `i` makes that dealer's term public. The worker
  therefore serves `y_i` only if position `i` ACKed (was never revealed in) at least `f + 1`
  sessions of `Q_ρ`; at most `f` dealers are faulty, so one of them is honest. Otherwise it
  withholds `y_i` and counts as one of the `f` missing openings.
- **Erasure rule (normative).**
  - `y_i` is public-safe, so `ρ_i = y_i − s_i` is exactly as sensitive as `s_i`.
  - An old holder MUST therefore erase `ρ_i`, and every individual `a_j(β_i)` it received,
    **together with** `s_i`, and no later than it erases `s_i`.
  - Erasing them right after `y_i` has been computed is recommended. To serve retransmissions,
    keep `y_i` (public-safe), not `ρ_i`.
  - A retained `ρ_i` or full set `{a_j(β_i)}` is as dangerous as a retained `s_i`.
  - **Dealers.** A dealer MUST erase its dual polynomial, and its seed if it used the seeded
    variant, no later than it erases its old share. The opened value `x = r + ρ` (§10.3) is
    public-safe only while `ρ = Σ_{j∈Q_ρ} ρ_j` stays unknown: then `ρ` is uniform and `r + ρ`
    is independent of `r`. One honest dealer that erases its `ρ_j` is enough to keep it unknown.
- On the new side, `Σ_j b_j(β_k) = x − s'_k`, so given `x` it is equivalent to `s'_k`.
  - A new holder MUST keep only `s'_k`. Once `s'_k` is persisted, it MUST erase
    `Σ_j b_j(β_k)` and the individual `b_j(β_k)`.
  - It also erases `x` after computing the §10.5 digest (persist `s'_k`, then delete `x`).
- X-Wing encryption of `y_i` in transit is recommended as defense in depth. That is a
  transport concern and does not change the bytes defined here.

### 10.3 Decoding (old holder, as a `pq_recon` player)

**Rule (normative).**
- **Input:** received `y_i` from distinct old slots `i < n`. Missing senders are absent. The
  old parameters must satisfy `1 ≤ t ≤ 7`, `n ≤ 20` and **`n ≥ t + 2f`**.
- **Output:** `x = Δ(0)`, where `Δ(Z)` has degree `≤ t−1` with coefficients in `R_q^54` and
  agrees **in full** (all 13,824 coordinates) with at least `t + f` received values. Also
  output the **disagreeing** slots `{i received : y_i ≠ Δ(β_i)}`, in ascending order.
- **Errors:** `NotEnoughResponses` if fewer than `t + f` values were received; `NoConsistentSet`
  if no such `Δ` exists.

**Decoding bound.** Suppose at most `f` of the `n` old holders are faulty, whether they send
wrong values or nothing.
- **Liveness.** At least `n − f ≥ t + f` honest values arrive, and they lie on
  `Δ = S + A` (with `A = Σ_{j∈Q_ρ} a_j`), so `x = Δ(0) = r + ρ`.
- **Uniqueness.** Any `Δ'` that agrees with `t + f` values agrees with at least `t` honest
  ones, so `Δ' = Δ`.
- `n ≥ t + 2f` is exactly the condition that gives both at once. Since uniqueness does not
  depend on which values a holder received, every honest new holder outputs the same `x`
  (and the same §10.5 digest). This holds even when faulty senders equivocate, or when
  different holders miss different senders.

**Beyond the bound** there is no guarantee.
- **Junk.** With `f + 1` random or junk values at `n = t + 2f`, decoding fails with
  `NoConsistentSet` (tested).
- **Coordinated coalition.** `f + 1` colluding senders who know `t − 1` honest openings can
  place their values on a different `Δ'`. The decoder then accepts `Δ'` and lists honest
  senders as disagreeing.
  - Any unique decoder has this limit; it is outside the fault model.
  - If the coalition sends the same values to everyone, the §10.5 digests agree, so
    digest-matching ACKs do not detect it.
  - The unit test `coalition_of_f_plus_one_can_mislead` documents this.

**Reference algorithm (non-normative).** Any algorithm that implements the rule conforms.
1. **Local projection `Π`.**
   - Weights: 54·256 uniform weights `τ[k][j]` from
     `SHAKE256("ACE-PQPRF-v1/DKR-PI" ‖ pi_seed ‖ attempt)`. `pi_seed` is fresh local
     randomness.
   - Projection: `Π(v)_c = Σ_{(k,j): e_j ≡ 2c+1 (mod 32)} τ[k][j] · v̂_k[j]` for S-slots
     `c = 0..15`.
   - Why it works: the 16 NTT slots with `e_j ≡ 2c+1` all map `β_i` to the same value
     `ω_c^i`, where `ω_c = ζ_32^{2c+1}`. So `Π` is `S`-linear, and the projected honest values
     lie on `Π(Δ)`, giving 16 Reed–Solomon codes over `Z_q`.
   - The weights are independent per NTT slot. That is fine because `Π` is local and never
     verified on chain.
2. **Locate.** Run Berlekamp–Welch per S-slot, with error capacity `⌊(m−t)/2⌋` for `m`
   received values, and a fast path when the projection is already consistent. The union of
   the error positions is the suspected set.
   - Projected errors are a subset of real errors, so if Berlekamp–Welch fails, the full
     decoding would fail too: return `NoConsistentSet`.
   - A suspected sender disagrees with `Π(Δ)`, hence with `Δ`.
3. **Interpolate.** Compute `Δ(0)` in full from the `t` lowest-slot unsuspected senders, per NTT
   slot, with Lagrange coefficients at the S-slot points.
4. **Verify in full.** Check every other unsuspected sender against `Δ`, coordinate by
   coordinate.
   - If one fails, `Π` missed an error. A fixed wrong `y_i` projects to the correct value in
     all 16 S-slots with probability `≤ 1/q`, so the miss probability is `≤ n/q` per attempt
     against senders who do not know `pi_seed`.
   - In that case retry with a fresh `Π` (`attempt + 1`, at most 4 attempts). After that,
     return `NoConsistentSet`.
   - The output never depends on `pi_seed`; only the running time does.

### 10.4 New-share assembly

- `s'_k = x − Σ_{j∈Q_ρ} b_j(β_k)`: the new holder subtracts its share of the mask from the
  opened value.
- The new shares lie on `S' = x − B` with `B = Σ_{j∈Q_ρ} b_j` (degree `≤ t'−1`), whose constant
  is `(r + ρ) − ρ = r`. So every PRF output is unchanged.
- Tests check this through `robust_decode` on the new committee's partials.

### 10.5 Opening digest (reconstruction vote)

```
d = SHA3-256("ACE-PQPRF-v1/DKR-X" ‖ recon_session ‖ x_body)
```

- The separator is the 18 ASCII bytes `ACE-PQPRF-v1/DKR-X`.
- `recon_session` is exactly **32 bytes**: the account address of the `pq_recon` session object,
  as its raw 32 address bytes (the big-endian bytes of the `0x…` hex form, which is also its
  BCS encoding).
- `x_body` is the **module-element body** of `x` (§4): 54·256 canonical NTT-domain elements,
  319 bits each, LE bit-packed. That is 551,232 B with no header.
- All fields have fixed lengths, so there are no length prefixes.
- The session binding stops votes from being replayed across sessions. The chain only compares
  digests: `pq_recon::vote` records each old holder's `d`, and the first `d` with `f + 1` votes
  is the session's result. New holders check the `x` they fetch against it. The chain never
  recomputes `d`.

### 10.6 Known-answer vectors

`test-fixtures/pilvi-dkr-c-kat-v1.json` has two cases (regenerated for the §1.1 prime, see §7):
- `(4,2) → (7,3)`, with old slot 1 sending junk;
- `(10,4) → (13,5)`, with old slots 0 and 7 sending junk and slot 4 missing.

**How the cases are built.**
- The old committees come from the §6 dealer, with the base KAT's seeds.
- Dealer `j = 0..t−1` of `Q_ρ` uses the §10.1 seeded variant with seed `prefix ‖ [j]`, where
  `[j]` is one byte. The vectors use `|Q_ρ| = t` dealers. On chain `|Q_ρ| ≥ n − f`, which only
  adds terms to the same sums; the unit tests run with `n − f` dealers. The prefixes are ASCII `kat-dkr-dealer-a` and `kat-dkr-dealer-b`.
- The junk opening for old slot `i` is the module element whose canonical NTT-domain values
  are sampled (§2.3) from `SHAKE256("ACE-PQPRF-v1/KAT-DKR-JUNK" ‖ [i])`, with `[i]` one byte.
  Junk senders send the same junk to every holder.

**What each case records.**
- For each dealer:
  - the seed;
  - for each coefficient in layout order, the SHA3-256 of its `pq_rq` export restricted to
    ring elements 0 and 53, the first and the last (2 × 1280 u64 limbs, each little-endian);
  - the SHA3-256 of every old and new evaluation's module-element body.
- For every old slot `i`, the SHA3-256 of the honest masked-opening wire for `y_i` and its
  first 64 bytes. These are recorded before junk is substituted or missing slots are dropped.
- The disagreeing set.
- `x`: the SHA3-256 of its body and its first 64 bytes.
- `d` with `recon_session = 00 01 … 1f`.
- The SHA3-256 of every new share's wire bytes.
- A PRF check: the new committee's value for the base KAT's input equals the base KAT's PRF
  value.

**Checks.**
- Regenerate with `cargo test -p pilvi regenerate_dkr_kat_fixture -- --ignored`.
- `scripts/kat_reference.py` re-derives the dealings, openings, `x`, `d`, the new shares and the
  PRF check independently. It checks that the claimed decoding satisfies the §10.3 rule and that
  `x = r + ρ`, with `r` and `ρ` taken directly from the §6 and §10.1 coefficients.

### 10.7 Timing (non-normative)

**Setup.**
- Command: `cargo bench -p pilvi --bench pilvi -- dkr`, release profile.
- Hardware: one core of an Apple-silicon laptop, rustc 1.98, with the §1.1 prime and rank 54 (Dec 2026).
- Parameters: `n = n' = 20`, `t = 7`, `f = 6`.

| Operation | Time |
|---|---|
| One dual dealing: sample `c_0, a_1..a_6, b_1..b_6`, then 20 old + 20 new evaluations | 63 ms |
| Decode 20 honest openings: 7 interpolated, 13 verified in full | 30 ms |
| Decode with `f = 6` junk openings among 20: Berlekamp–Welch locates them, 7 verified in full | 24 ms |
| Decode with `f = 6` missing (14 received) | 19 ms |

**What the decode cost covers.**
- Decode time grows with:
  - the number of received values, since each is projected (13,824 field multiplications per
    value);
  - the number of senders verified in full after interpolating from `t`.
- The Berlekamp–Welch solve on the 16 projected `Z_q` codes runs only when the projection is
  inconsistent (the junk row). It adds a few milliseconds at most.
- Every case is small next to receiving 20 × 551 KB of openings.

**Constant time.** The decoder is not constant-time. Its inputs `y_i` and its output `x` are
public-safe (§10.2), so this is acceptable. `OpenedValue` is still zeroized on drop.

---

## 11. `pq_vss` Π_LA dealing (interop with `ace::pq_vss`)

**Status.** Module `pilvi::vss` implements the dealer and the recipient for the on-chain
hash-commitment VSS. It covers both modes: single-committee sessions (`pq_dkg`) and dual
sessions (`pq_dkr`, DKR Option C, §10).

**Normative sources.**
- **The Move modules `ace::pq_vss` and `ace::pq_rq` are normative** for everything the chain
  stores or checks. These are `contracts/pq-vss/sources/pq_vss.move` and `pq_rq.move`; the
  auditor docs are `docs/auditor/wire-formats.md` §5 and `protocols.md` §6.
- §11.1–§11.2 and §11.6 only restate those modules. If they ever disagree with Move, Move wins,
  and this crate must be fixed.
- §11.3 (dealer randomness) and §11.5 (point-to-point plaintext) are off-chain conventions,
  frozen here.

**Notation.** `‖` is concatenation, `u64` is 8 bytes LE (BCS), addresses are 32 raw bytes
(BCS), and all hashes are SHA3-256 unless stated otherwise.

### 11.1 Elements, positions and segments

**`pq_rq` element.** One `R_q` element is a `vector<u64>` of 1280 limbs, in the coefficient
domain (not NTT).
- Coefficient `j` occupies limbs `[5j, 5j+5)`, little-endian.
- Every coefficient must be canonical (`< q`), with `q` the §1.1 prime. The Move constants
  `Q0..Q4` and `MU0..MU5 = ⌊2^640/q⌋` of `ace::pq_rq` must encode that prime;
  `scripts/derive_params.py` prints them.
- BCS of one element is `80 0a` (ULEB128 of 1280) followed by 10,240 bytes: 10,242 B in total.
- Converting to pilvi: an element's NTT (§1.2) is its pilvi ring element. A recipient's share
  `e_0..e_53` becomes a pilvi `Share` (NTT domain, §8) by taking the NTT of each element.
- `β_i = X^{16 i}` evaluated by signed rotations (`pq_rq::eval_at_root`) equals the NTT-domain
  evaluation at slot points `ζ_32^{(i·e_j) mod 32}` (§1.3, §6). Tests check this.

**Positions.**

| | Single (`new_session`) | Dual (`new_dual_session`) |
|---|---|---|
| Positions `p` | `0..n` | old holder `i` ↦ `p = i`; new holder `k` ↦ `p = n + k` |
| Evaluation point | `β_p` | `β_i` (old), `β_k` (new): indices restart per segment |
| Thresholds | `t = ⌊(n−1)/3⌋ + 1`, `4 ≤ n ≤ 20` | `t` from `n`, `t'` from `n'`, both sizes in `[4, 20]` |
| Coefficient list (`L` elements) | `[c_0, a_1..a_{t−1}]`, `L = t` | `[c_0, a_1..a_{t−1}, b_1..b_{t'−1}]`, `L = t + t' − 1` |
| Polynomial evaluated at `p` | columns `0..t` | old: columns `0..t`; new: column `0`, then columns `t..t+t'−1` |

- Each "column" is one coefficient of the list: 54 ring elements for the secret, one for the
  mask `r`.
- An address that holds two positions (one per segment) verifies and ACKs each position on its
  own.

### 11.2 What the chain fixes (restated from Move)

**Opening for position `p`.** 55 elements plus a 32-byte salt `γ_p`:
- `e_m = f^{(m+1)}(β)` for `m < 54`: the secret vector, with `f^{(m+1)}` the ring-element-`m`
  slice of the coefficient list;
- `e_54 = r(β)`: the Π_LA mask.

**Leaves and commitments.**

```
leaf_m = SHA3-256(BCS(e_m))
c_p    = SHA3-256("ACE-PQVSS-v1/commit" ‖ session ‖ u64 p ‖ γ_p ‖ leaf_0 ‖ … ‖ leaf_54)
```

`p` is the global position in both modes.

**Challenge.**

```
single: seed = SHA3-256("ACE-PQVSS-v1/challenge" ‖ session ‖ c_0 ‖ … ‖ c_{n−1})
dual:   seed = SHA3-256("ACE-PQVSS-v1/dual-challenge" ‖ session ‖ u64 n ‖ u64 n' ‖ u64 t
                        ‖ u64 t' ‖ c_0 ‖ … ‖ c_{n+n'−1})
d_m    = SHA3-256(seed ‖ u64 m) read as a little-endian u256, for m < 54;   d_54 = 1
```

**z and z_hash.**

```
z_l    = r_l + Σ_{m<54} d_m · f^{(m+1)}_l     coefficient-wise in Z_q, l = 0..L−1
z_hash = SHA3-256("ACE-PQVSS-v1/z-hash" ‖ session ‖ BCS(z))
BCS(z) = ULEB128(L) ‖ BCS(z_0) ‖ … ‖ BCS(z_{L−1})
```

**Relation** (recipient before ACK; chain on reveal):

```
e_54 + Σ_{m<54} d_m e_m = P_p(β)
```

`P_p` is position `p`'s polynomial over z (§11.1 table). The shared `z_0` is what enforces
`a(0) = b(0)`.

### 11.3 Dealer (`Dealing::single`, `Dealing::dual`, `Dealing::deal`)

**Inputs.**
- A secret 32-byte **dealing seed**;
- the 32-byte session address;
- the layout `(n, t)` or `(n, t, n', t')`;
- optionally a fixed constant term.

The dealing is a deterministic function of these inputs, so a restarted dealer regenerates it
byte for byte.

**How the dealer chooses its values is not visible to the chain or the recipients.** The
derivations below are frozen so that the KATs (§11.7) and restarts reproduce. An independent
dealer may use any uniform randomness.

**Derivations.**

1. **Secret coefficients.**
   - `poly_seed = SHA3-256("ACE-PQVSS-v1/deal/poly" ‖ seed ‖ session)`, then
     `DualPolynomial::from_seed(poly_seed, t, t')` (§10.1). Single mode uses `t' = 1`, so the
     list is `[c_0, a_1..a_{t−1}]`.
   - A fixed constant replaces `c_0` after sampling, so the stream positions are unchanged.
   - Each coefficient is converted to the coefficient domain by the INTT (§1.2).
2. **Mask `r`.** `L` elements whose canonical coefficients are sampled directly in the
   coefficient domain: §2.3 rejection sampling on
   `SHAKE256("ACE-PQVSS-v1/deal/mask" ‖ seed ‖ session)`, element `l` outer, coefficient `j`
   inner.
3. **Salts.** `γ_p = SHA3-256("ACE-PQVSS-v1/deal/salt" ‖ seed ‖ session ‖ u64 p)`.
4. **X-Wing `eseed`** (helper for the node, `Dealing::xwing_eseed`):
   `SHAKE256("ACE-PQVSS-v1/deal/xwing-eseed" ‖ seed ‖ session ‖ u64 p)`, first 64 bytes.
   - Its own domain keeps it independent of items 1–3.
   - Every (session, position) gets a distinct `eseed`, as `encrypt_derand` requires.

**Computation.**
1. Openings, by `eval_at_root` on the coefficient lists (§11.1).
2. Commitments.
3. Challenge seed and scalars.
4. `z`, then `z_hash`.

The secret coefficients and the mask are zeroized after use. The openings and the seed are
zeroized when the `Dealing` is dropped.

**Erasure.** The dealing seed regenerates the whole polynomial. In DKR it must therefore be
erased under the same rule as the dual polynomial (§10.2, dealers).

### 11.4 Recipient (`verify_opening`, `verify_plaintext`)

**Inputs.**
- The session address and layout;
- the **on-chain** `commitments` and `z_hash`;
- `z` and the opening, from the plaintext (§11.5) or, on the reveal path, from
  `get_z_element` / `get_revealed_element` / `get_revealed_salt`;
- the position being verified.

**Checks.** The recipient ACKs only if all of these pass:

| # | Check | Error on failure |
|---|---|---|
| 1 | Layout valid (§11.1); one commitment per position; position in range | `InvalidParameters` / `InvalidIndex` |
| 2 | `z` has `L` elements, each with 1280 canonical limbs | `Malformed` |
| 3 | `z` hashes to `z_hash` | `ZHashMismatch` |
| 4 | The opening has 55 elements, each with 1280 canonical limbs | `Malformed` |
| 5 | The opening hashes to `commitments[p]` | `CommitmentMismatch` |
| 6 | The relation (§11.2) holds in `R_q` | `RelationMismatch` |

- Canonicality is enforced exactly as the chain enforces it on reveal. A recipient therefore
  never ACKs an opening the chain would refuse to verify.
- Check 6 recomputes the challenge from all commitments, so tampering with any commitment,
  including another position's, fails it.

**Output.** `ReceivedShare { segment, share }`:
- `share` is `e_0..e_53` in pilvi form;
- its index is the index **within the segment's committee**;
- what it is depends on the segment:

| Segment | `share` is | How it is used |
|---|---|---|
| single | `f_j(β_k)` | `s_k = Σ_{j∈Q} f_j(β_k)`, via `aggregate` |
| old | `a_j(β_i)` | `ρ_i = Σ_{j∈Q_ρ} a_j(β_i)`, via `aggregate`; then `masked_opening` (§10.2) |
| new | `b_j(β_k)` | `Σ_{j∈Q_ρ} b_j(β_k)`, then `assemble_new_share` (§10.4) |

`verify_plaintext` first decodes the plaintext (§11.5). It requires the embedded session,
layout and position to equal the expected ones (`InvalidParameters` otherwise).

### 11.5 Point-to-point plaintext, version 1 (`Dealing::plaintext`, `Plaintext`)

These are the bytes a dealer encrypts to the holder of position `p`. The encryption itself
(X-Wing, `vss-common`) and its associated data belong to the node. The layout is BCS-shaped:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `version` = `0x01` |
| 1 | 1 | `mode`: `0x00` single, `0x01` dual |
| 2 | 32 | `session` address |
| 34 | 8 | `u64 position` (global `p`) |
| 42 | 8 | `u64 n` |
| 50 | 8 | `u64 t` |
| 58 | 8 | `u64 n'` (`0` in single mode) |
| 66 | 8 | `u64 t'` (`0` in single mode) |
| 74 | 32 | salt `γ_p` |
| 106 | 1 + 55 · 10,242 | `opening`: BCS `vector<vector<u64>>`, `e_0..e_54` |
| 563,417 | 1 + L · 10,242 | `z`: BCS `vector<vector<u64>>`, `z_0..z_{L−1}` |

**Length.** `108 + (55 + L) · 10,242` bytes: 583,902 B for `(4,2)`, 696,564 B for
`(20,7)→(20,7)`.

**Properties of the layout.**
- Each element's bytes are exactly its leaf preimage.
- The `z` field is exactly the `BCS(z)` of `z_hash`.

**Decoding is strict.**
- The version must be `0x01` (`UnsupportedVersion` otherwise).
- The mode must be known, and single mode must have `n' = t' = 0`.
- The layout must be valid, and the position must be in range.
- Both ULEB counts must be the exact single bytes `0x37` (55) and `L`.
- Every element prefix must be `80 0a`.
- There must be no trailing bytes.

Decoding checks structure only. Canonicality and the hashes are checked by §11.4.

### 11.6 On-chain call arguments (`commit_args`, `z_upload_calls`, `reveal_calls`)

Each list holds the BCS-encoded entry-function arguments after the signer.

| Entry function | Arguments |
|---|---|
| `on_dealer_commit` | `[session_addr, commitments: vector<vector<u8>>, ct_digests: vector<vector<u8>>, z_hash: vector<u8>]`. `ct_digests[p]` = SHA3-256(BCS(`pke::Ciphertext`)), supplied by the node. |
| `on_dealer_upload_z` | `[session_addr, u64 element_start, elements: vector<vector<u64>>]` |
| `on_dealer_reveal` | `[session_addr, u64 recipient_idx (= global p), u64 element_start, salt: vector<u8>, elements: vector<vector<u64>>]` |

**Chunking.**
- Elements are sent in order, at most `MAX_ELEMENTS_PER_TX = 5` per call.
- z needs `⌈L/5⌉` calls; one opening (55 elements) needs 11 calls.
- The salt is given only on the call with `element_start = 0` (BCS `20 ‖ γ_p`). Later calls
  pass the empty vector (`00`).

**Ordering, enforced by the chain.**
- Upload z only after the ACK window, and only with ≤ `f` non-ACKers (per segment in dual mode).
- Reveal only after all of z is uploaded.
- Reveal every non-ACKer.

### 11.7 Known-answer vectors

`test-fixtures/pq-vss-dealing-kat-v1.json` has two cases (regenerated for the §1.1 prime, see §7):
- a single `(4,2)` dealing;
- a dual `(4,2)→(7,3)` dealing.

Each case records:
- the session address and the dealing seed, which is `SHA3-256(label)`;
- all commitments;
- the challenge seed and `d_0..d_54` (decimal);
- `z_hash`, and `z` (each element as 10,240 LE bytes);
- the `on_dealer_upload_z` and `on_dealer_commit` argument lists, using dummy ct digests
  `SHA3-256(BCS(u64 p))` as in `pq_vss::deal_dummy_for_testing`;
- per position: segment, index, salt, plaintext length and SHA3-256, the SHA3-256 of the share's
  pilvi wire bytes (§4), and the X-Wing `eseed`;
- the complete `on_dealer_reveal` argument lists of one position: `p = 3` (single) and `p = 6`
  (dual, new holder `k = 2`).

**Size.** The full reveals make the file about 2.3 MB. That is the price of letting a Move unit
test replay a complete reveal.

**Session addresses.** Each case is rebuilt from its own `session_hex`. A Move unit test cannot
choose its session address, so the file can be regenerated for the addresses the test produces:

```
PQ_VSS_KAT_SESSIONS=<hex single>,<hex dual> \
  cargo test -p pilvi regenerate_vss_kat_fixture -- --ignored
```

Without the variable, the defaults `0x…5e50` and `0x…5e51` are used. The fixture test passes
for any addresses. The checked-in file was generated for the address the Move KAT replay
(`contracts/pq-vss/tests/pq_vss_kat_tests.move`) gets, `0xe46a3c36…c3ec8a0a`, for both cases.
After a change of `q` the Move replay must re-embed its constants from the regenerated file.

**Independent check.** `python3 worker-components/pilvi/scripts/vss_reference.py` does three
things:
1. It checks its `pq_rq` mirror against the known answers the Move tests pin:
   `eval_at_root`, `eval_at_root_split`, `mul_acc_chunk` and the `z_hash` vector. They depend
   on `q`; `python3 scripts/vss_reference.py --move-known-answers` prints the values for the
   §1.1 prime as Move asserts.
2. It re-derives every case from (seed, session), using its own radix-2 transforms. Shares are
   computed by NTT-domain Horner evaluation, a different path from the rotations.
3. It replays the recorded reveal through the chain's chunk, commitment and relation checks.

The Rust unit tests pin the same Move known answers.

### 11.8 Timing (non-normative)

Measured with `cargo bench -p pilvi --bench pilvi -- vss`, release build, one Apple-silicon core,
with the §1.1 prime and rank 54 (Dec 2026).

| Operation (`n = 20`, `t = 7`) | Time |
|---|---|
| Single dealing, 20 positions | 44 ms |
| Dual dealing, `(20,7)→(20,7)`, 40 positions | 87 ms |
| Verify one plaintext, single mode (decode, `z_hash`, 55 leaves, relation, 54 NTTs) | 2.6 ms |
| Verify one plaintext, dual new segment (`L = 13`) | 2.7 ms |

A dealing is dominated by hashing the 55 leaves per position (563 KB of SHA3) and by the
INTT of the secret coefficients. Each evaluation is just additions (signed rotations).
