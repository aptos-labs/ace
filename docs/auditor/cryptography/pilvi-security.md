# Pilvi: parameters, thresholds and security status

What the other documents leave out about the Pilvi threshold PRF: where the parameters come from and how they were checked, why the threshold is not configurable, the proofs that exist and the ones still missing, concerns about the source paper, and the related literature.

The conventions themselves are frozen in [`worker-components/pilvi/SPEC.md`](../../../worker-components/pilvi/SPEC.md) (§1 parameters, §9 deviations from the paper). The protocols are in [`../protocols.md`](../protocols.md) (§6.4 lists the open proof obligations of resharing).

## 1. Parameters

Decided values (all in SPEC.md §1; `K = 32`, `Q = 2^48`, `ξ = 8`, all $t \in [2, 7]$, with $t = 7$ binding for $p$ and $q$):

| Item | Value |
|---|---|
| Max committee | 20 nodes, so $K = 32$ evaluation points |
| Threshold | derived: $f = \lfloor (n-1)/3 \rfloor$, $t = f + 1$ ($t \le 7$) |
| Fault model | BFT $n \ge 3f + 1$; privacy against $t - 1 = f$, robustness against $f$ Byzantine |
| $Q$ | $2^{48}$ distinct inputs over the root secret's lifetime |
| Lattice security | at least 128 bits by lattice-estimator cost (primal uSVP/BDD, MATZOV) under adaptive corruption within one epoch, i.e. a static target of $128 + \log_2 \binom{20}{6} \approx 143.2$ bits (a guessing argument, not yet a written proof) |
| Statistical term (Pilvi Thm 6) | at most $2^{-128}$ in total over $Q$, i.e. at most $2^{-(128+48)}$ per query including union-bound factors |
| Correctness (Pilvi Thm 5) | at most $2^{-64}$ per evaluation, worst case over all $t$-subsets |

### 1.1 What $Q$ means

$Q$ is the number of **distinct inputs ever evaluated** under one root secret $r$, not the size of the input space. The security proof swaps $\lfloor s^\top y \rceil$ for $\lfloor s^\top y + e \rceil$, which fails with probability $\varepsilon$ per query. A union bound gives $Q \cdot \varepsilon$, so $\log q$ grows by about one bit per bit of $\log Q$.

$Q$ is not a hard cap. Past it the bound degrades by one bit per doubling ($2^{64}$ queries give $2^{-112}$), the same kind of linear loss as BLS signatures have in the number of signing queries (Coron's $q_s$). Resharing does not reset the count: it keeps $r$.

### 1.2 Concrete parameters

| Symbol | Value |
|---|---|
| module rank $n$ | **54** ($n \cdot \varphi = 13824$). The minimum for the 143.2-bit static target is 53 (145.6 bits); one rank of margin gives 148.5 bits static and about 133.2 bits adaptive within an epoch. Raised from 49 on 2026-12-11 |
| $\log_2 q$ | **318.24**, $q = \texttt{0x4b95623e69f937} \cdot 2^{264} + 1$ (a proven Proth prime; SPEC.md §1.1) |
| $p$ | $2^{95}$ |
| $u$ | 2 |
| LWE noise $\chi_1^*$ (canonical) | $2^{7.18}$ |
| key share $n \cdot \varphi \cdot \log q$ | about 537 KiB (551,235 B serialized; SPEC.md §9) |
| one $R_q$ element | about 9.9 KB |
| partial $\varphi \cdot \log p$ | about 2.97 KB |
| hashed input $y$ | about 4.4 Mbit, local only |
| worker evaluation | 13,824 modular multiplications at 318 bits plus one inverse NTT; measured about 0.95 ms per core including hashing (0.87 ms at rank 49). Keep $s_i$ in NTT form |

### 1.3 How the parameters were checked

- **Provenance.** A Python port of the lattice-estimator's primal attacks reproduces all 56 entries of Pilvi Tables 3 and 4. $\rho$ and $\gamma$ come from the paper's "first $t$ points" heuristic (exhaustive for $K = 16$, hill-climb for $K = 32$).
- **Verification (Dec 2026).** The real lattice-estimator (commit `67e4e7d`, Sage 10.7) on the instance $\mathsf{LWE}_{R,n,\cdot,q,\chi_1^*}$ with a uniform secret. The noise is read conservatively: coefficient $\sigma = 2^{7.18} / (\sqrt{2\pi} \cdot \sqrt{256}) \approx 3.62$.
  - The best attack is BDD. Rank 47 gives 127.98 bits, rank 48 gives 130.8, rank 49 gives 133.7. The dual and dual-hybrid attacks are 1.2 to 1.5 bits more expensive.
  - Sanity check: all 7 sampled entries of Pilvi's tPKE tables reproduce.
- **Adaptive re-run (2026-12-11).** Same pipeline, frozen prime:

  | rank | 49 | 51 | 52 | 53 | 54 | 55 | 56 |
  |---|---|---|---|---|---|---|---|
  | bits | 133.67 | 139.56 | 142.57 | 145.63 | 148.49 | 151.54 | 154.61 |

- **Decision.** The metric is the estimator cost, not core-SVP. Rank 49 met 128 bits for a static adversary. It was raised to rank 54 to keep 128 bits under adaptive corruption within an epoch (minimum 53, plus 1 margin).
  - Core-SVP at least 128 (static) would need rank 58, about 577 KB per share. Quantum core-SVP would need about rank 61.
- **Still open.** The $\rho$ bounds of Kim, Kim and Lee (ePrint 2026/1559) may allow a smaller $p$ and $q$. Adopting them needs verification first.

## 2. Why the threshold is not configurable

PQ secrets ignore a configurable threshold. `pq_dkg` and `pq_dkr` derive $f = \lfloor (n-1)/3 \rfloor$ and $t = f + 1$ from the committee size (examples: $n = 4$ gives $t = 2$, $n = 10$ gives $t = 4$, $n = 16$ gives $t = 6$, $n = 20$ gives $t = 7$; see [`../protocols.md`](../protocols.md) §3.5).

- Privacy needs $t \ge f + 1$. Hash-only robustness needs $t \le n - 2f$ (SPEC.md §10.3). Under BFT the two meet at $t = f + 1$.
- Every node is an independent party. No guarantee depends on which operator runs which nodes.
- **Rejected (Dec 2026): a configurable threshold.** Hash-only decoding corrects only $\lfloor (n-t)/2 \rfloor$ wrong values, so $t > f + 1$ at $n = 3f + 1$ lets fewer than $f$ malicious nodes block requests (every decode fails) or epoch changes (they refuse to ACK beyond a smaller reveal cap).
- The cost of the derived threshold: at $n = 20$ the PQ design tolerates 6 colluding nodes. A scheme whose shares can be checked one by one needs only $n \ge t + f$, so it tolerates up to $\lfloor (n-1)/2 \rfloor$ (10 at $n = 20$). Per-share verifiability needs lattice commitments and zero-knowledge proofs, which were rejected for size and complexity.

## 3. Security status

| Claim | Status |
|---|---|
| Pilvi dPRF weak pseudorandomness (trusted dealer, static corruption, fewer than $t$ corrupt) | **Proven** (ePrint 2025/1691 Thm 6, threshold-LWE reduces to LWE) |
| Correctness for random inputs | **Proven** (Thm 5), with the corrected union bound (§5) |
| (a) DKG instead of a trusted dealer | **Lemma to write** (sketch in §4) |
| Mask-and-open resharing: $\Pi_{LA}$ over the joint old/new code (SPEC.md §10.1) | **Needs proof** (VSS-level, a routine generalization) |
| Mask-and-open resharing: the public $\Delta = S + A$ leaks nothing about $r$ (SPEC.md §10.2) | **Needs proof** (simulation, including mobile corruption and the erasure rule of [`../protocols.md`](../protocols.md) §6.4) |
| (b) Two independent sharings of $r$ across epochs, with rounded partials published under both | **Open research** |
| Robustness against malicious partials | unique decoding under $n \ge t + 2f$ |

The full list of obligations, with the adaptive-corruption argument, is in [`../protocols.md`](../protocols.md) §6.4.

## 4. Sketch for (a): jointly generated keys

There is no public key, and the $\Pi_{LA}$ commitments are hiding. So the adversary sees only $t - 1$ evaluations of each honest polynomial, independent of the honest constant. Rushing aborts, or influence over the qualified set $Q$, cannot bias $r$ in a way correlated with its view. (The GJKR-style bias attack needs a published $g^x$; there is none here.)

The simulator extracts the adversarial polynomials from the at least $t$ shares that honest parties receive; no random-oracle extraction is needed. The honest shares become $s^*_k + a_k$ with known $a_k$.

The non-black-box step: $\lfloor (s^* + a)^\top y \rceil \neq \lfloor s^{*\top} y \rceil + \lfloor a^\top y \rceil$, because rounding is not additive. So $a_k^\top y$ must be added at the threshold-LWE level before rounding, which means redoing Pilvi's reduction with known offsets.

## 5. Concerns about ePrint 2025/1691

1. Fig. 7's $\mathsf{Rec}$ should reduce mod $p$, not mod $q$ (ACE does; SPEC.md §9).
2. Thm 5 omits the $\varphi$ factor that Remark 4 states.
3. Thm 6's $(2\xi\chi\sqrt{\varphi} + 1)\,p/q$ is per coefficient and per rounding. It omits $\varphi$, $(K+1)$ and $Q$.
4. Remark 5 says the noise is $\chi$, but via Thm 1 it is $\chi_1^* = \chi / (2(\xi + \gamma))$, up to $2^{30}$ smaller at $K = 32$.
5. The $Q$-bounded variant gives the dPRF no modulus saving.
6. The tPKE script may pass the canonical Gaussian as $\chi / \sqrt{2\pi}$ without $/\sqrt{\varphi}$, which would make the published tPKE parameter picks optimistic (for example $K = 16$, $Q = 2^{32}$, $t = 2$: about 113 bits). Worth asking the authors.

ACE's numbers already correct for 1 to 4.

## 6. Related literature (Dec 2026)

- **Tulva** (the Pilvi authors): trusted dealer; DKG is left to future work.
- **Jambon** (ePrint 2026/2290): withdrawn 2026-11-14.
- **Hermine** (ePrint 2026/419): proactive, but for short-secret signatures.
- **Kim, Kim and Lee** (ePrint 2026/1559): better $\rho$ bounds.
- Nothing covers (b), the two sharings across epochs.

## 7. Recommended next steps

- Engage the Pilvi and Tulva authors on (a), on (b), and on a tighter rounding analysis. A tighter analysis could cut $q$ by more than 100 bits but departs from the published proof.
- Verify and decide on the Kim–Kim–Lee $\rho$ bounds (§1.3).
- Deploy to testnet only until (a) and (b) are resolved.
