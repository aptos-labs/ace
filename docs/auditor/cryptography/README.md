# ACE Cryptographic Specification

The cryptographic reference for the network: constructions, parameters, domain-separation tags and security assumptions of the primitives it uses.

Protocols: [`../protocols.md`](../protocols.md). Byte layouts: [`../wire-formats.md`](../wire-formats.md). Terms: [`../glossary.md`](../glossary.md). Trust model: [`../trust-model.md`](../trust-model.md).

## Files

| Primitive | Where | Used for |
|---|---|---|
| X-Wing PKE (scheme 2) | [`pke.md`](./pke.md) §2 | Epoch keys, point-to-point dealings, request envelopes, responses |
| SHA3-256 KDF and HMAC | [`symmetric.md`](./symmetric.md) | Epoch-key and dealing-seed derivation (KDF) |
| Pilvi distributed PRF over $R_q$ | `worker-components/pilvi/SPEC.md` (normative) | Secrets, shares, partials, robust decoding, DKR reconstruction and its hash |
| `pq_vss` dealing (hash commitments, Π_LA) | `worker-components/pilvi/SPEC.md` §11, [`../protocols.md`](../protocols.md) §6.1–§6.2, [`../wire-formats.md`](../wire-formats.md) §5 | DKG and DKR dealings |
| Pilvi parameters, threshold policy, security status | [`pilvi-security.md`](./pilvi-security.md) | How the parameters were checked, why the threshold is not configurable, proven and open claims, concerns about the paper |
| Ed25519 | RFC 8032; `worker-components/network-node/src/pq/wire.rs` | Nodes' account keys: transactions, and the aggregate shares an old holder serves in `pq_recon` (signed, [`../wire-formats.md`](../wire-formats.md) §5.8). Pull requests are unsigned. |

## Notation

- $\|$ is byte concatenation. $\mathsf{LE64}(x)$ is 8-byte little-endian. $\mathsf{BCS}(\cdot)$ is Aptos's Binary Canonical Serialization: a byte vector is $\mathsf{ULEB128}(\mathsf{len}) \| \mathsf{bytes}$.
- $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$ with the ACE-PQPRF-v1 prime $q$ ($\log_2 q \approx 318.24$, SPEC.md §1.1).
- $n$ committee size, $f = \lfloor (n-1)/3 \rfloor$, $t = f + 1$.
- $x \in_R S$: $x$ sampled uniformly from $S$.

## Random number generation

| Component | RNG | Usage |
|-----------|-----|-------|
| TS SDK | WebCrypto `crypto.getRandomValues` / Node `crypto.randomBytes` | Response keys, X-Wing encapsulation coins |
| Rust node | `rand::rngs::OsRng` | Epoch seeds, dealing seeds, X-Wing encapsulation coins |

Dealings are derandomized from per-session seeds so that a restarted dealer reproduces byte-identical commitments and ciphertexts: the dealer of VSS session `s` samples a random 32-byte `seed_s`, persists it before it commits, and derives the dealing from `KDF(seed_s, s)` ([`../wire-formats.md`](../wire-formats.md) §5.7; derivations in SPEC.md §11.3). The seeds are erased with the epoch change their session's material is tagged with (for a DKR dealer, the old epoch change).

## Out of scope

- **Formal proofs** for Π_LA over the dual code, the privacy of the public $\Delta$ in a DKR, Pilvi with a distributed (not trusted) dealer, and adaptive corruption across epochs. These are open obligations, listed in [`../protocols.md`](../protocols.md) §6.4 and summarized with their status in [`pilvi-security.md`](./pilvi-security.md) §3.
- **On-chain encryption or decryption.** Move only decodes PKE formats; the chain never holds a private key.

## References

**Standards.**
- RFC 2104 — HMAC.
- RFC 5869 — HKDF.
- RFC 7748 — X25519.
- RFC 8032 — Ed25519.
- RFC 8439 — ChaCha20 and Poly1305.
- FIPS 202 — SHA-3.
- FIPS 203 — ML-KEM.
- draft-connolly-cfrg-xwing-kem-11 — X-Wing.

**Academic.**
- Pilvi: distributed weak PRF over module lattices, IACR ePrint 2025/1691 (Fig. 7 is the construction ACE follows; SPEC.md §9 lists where ACE interprets or departs from it).
- Shamir. "How to Share a Secret." Commun. ACM 22(11), 1979.
- Herzberg, Jakobsson, Jarecki, Krawczyk, Yung. "Proactive Secret Sharing or: How to Cope with Perpetual Leakage." CRYPTO 1995.
- Desmedt, Jajodia. "Redistributing Secret Shares to New Access Structures and Its Applications." ISSE-TR-97-01, 1997.
