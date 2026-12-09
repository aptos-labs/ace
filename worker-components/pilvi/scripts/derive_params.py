#!/usr/bin/env python3
# Copyright (c) Aptos Labs
# SPDX-License-Identifier: Apache-2.0
"""Reproduce the frozen Pilvi dPRF field constants (see ../SPEC.md §1).

    python3 derive_params.py

Prime rule:
  c0 = ceil(2^54.24)             (exactly: the least integer with c0^25 >= 2^1356)
  c  = the least odd c >= c0 for which q = c * 2^264 + 1 is prime
  q  = c * 2^264 + 1
This gives log2 q = 318.2400 (just above the 318.231 bound of the statistical term, proposal
§3.3), 3q < 2^320 (40-byte sampler) and a 5x64-bit limb layout [1, 0, 0, 0, c << 8]: three zero
middle limbs and a low limb of 1, which keeps Montgomery reduction cheap.

q - 1 = c * 2^264 with c odd, so the 2-adicity of q is exactly 264: Z_q has power-of-two roots
of unity up to order 2^264 (FFT-friendly for future hash-based proofs over F_q, see ace-pq-spec
docs/proposals/pq-verifiable-partials.md §4). q = 1 (mod 512) follows.

Primality proof (Proth's theorem): q = c * 2^k + 1 with c odd and c < 2^k is prime iff some a
has a^((q-1)/2) = -1 (mod q). The script finds such a witness a and checks it; that check is a
complete, deterministic proof. Baillie-PSW (64 Miller-Rabin bases plus a strong Lucas test) is
run as well, as a cross-check. Every rejected smaller candidate is shown composite by a failed
Euler test (a^((q-1)/2) not in {1, -1}) or a small factor.

Root of unity rule:
  g   = smallest quadratic non-residue mod q (the Proth witness search finds it)
  psi = g^((q-1)/512) mod q      (a primitive 512-th root of unity, psi^256 = -1)

The script also prints the constants the other implementations hard-code: the Montgomery
constants of field.rs, the Barrett constant of ring.rs, and Q0..Q4 / MU0..MU5 of the Move module
`ace::pq_rq` (MU = floor(2^640 / q)).
"""
import math

C_EXP_NUM, C_EXP_DEN = 1356, 25  # c0 = ceil(2^(1356/25)) = ceil(2^54.24)
K_SHIFT = 264  # q = c * 2^264 + 1


def miller_rabin(n, bases):
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in bases:
        a %= n
        if a in (0, 1, n - 1):
            continue
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def jacobi(a, n):
    a %= n
    r = 1
    while a:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                r = -r
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            r = -r
        a %= n
    return r if n == 1 else 0


def strong_lucas(n):
    if math.isqrt(n) ** 2 == n:
        return False
    D = 5
    while jacobi(D, n) != -1:
        D = -D - 2 if D > 0 else -D + 2
    P, Q = 1, (1 - D) // 4
    d, s = n + 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    def inv2(x):
        return (x * pow(2, -1, n)) % n

    U, V, Qk = 1, P, Q % n
    for bit in bin(d)[3:]:
        U, V = (U * V) % n, (V * V - 2 * Qk) % n
        Qk = (Qk * Qk) % n
        if bit == "1":
            U, V = inv2(P * U + V), inv2(D * U + P * V)
            Qk = (Qk * Q) % n
    if U == 0 or V == 0:
        return True
    for _ in range(s - 1):
        V = (V * V - 2 * Qk) % n
        Qk = (Qk * Qk) % n
        if V == 0:
            return True
    return False


SMALL_PRIMES = [p for p in range(2, 2000) if all(p % k for k in range(2, int(p**0.5) + 1))]


def bpsw(n):
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    return miller_rabin(n, SMALL_PRIMES[:64]) and strong_lucas(n)


def proth(q):
    """For q = c*2^k + 1 with c odd, c < 2^k: ("prime", a) with a^((q-1)/2) = -1 (Proth's
    theorem; a is then the least quadratic non-residue), or ("composite", reason)."""
    for p in SMALL_PRIMES:
        if q % p == 0:
            return "composite", f"divisible by {p}"
    for a in range(2, 1000):
        x = pow(a, (q - 1) // 2, q)
        if x == q - 1:
            return "prime", a
        if x != 1:
            return "composite", f"Euler test fails for a = {a}"
    raise AssertionError("no Proth witness below 1000")


def ceil_pow2_frac(num, den):
    """The least integer c with c^den >= 2^num, i.e. ceil(2^(num/den))."""
    lo, hi = 1, 1 << (num // den + 2)
    while lo < hi:
        m = (lo + hi) // 2
        if m**den >= 1 << num:
            hi = m
        else:
            lo = m + 1
    return lo


def limbs(x, n=5):
    return [(x >> (64 * i)) & ((1 << 64) - 1) for i in range(n)]


def fmt_limbs(x, n=5):
    return "[" + ", ".join(f"0x{l:016x}" for l in limbs(x, n)) + "]"


def main():
    c0 = ceil_pow2_frac(C_EXP_NUM, C_EXP_DEN)
    c = c0 | 1
    rejected = []
    while True:
        q = c * 2**K_SHIFT + 1
        verdict, why = proth(q)
        if verdict == "prime":
            g = why
            break
        assert not bpsw(q)
        rejected.append((c, why))
        c += 2
    assert c % 2 == 1 and c < 2**K_SHIFT  # Proth's theorem applies
    assert pow(g, (q - 1) // 2, q) == q - 1  # the Proth witness: q is prime
    assert bpsw(q)  # cross-check
    assert q % 512 == 1 and 2**318 < q < 2**319 and 3 * q < 2**320
    assert 318.24 <= math.log2(q) < 318.4
    two_adicity = ((q - 1) & -(q - 1)).bit_length() - 1
    assert two_adicity == K_SHIFT
    # g is the least QNR: 2..g-1 are residues.
    assert all(pow(a, (q - 1) // 2, q) == 1 for a in range(2, g))

    psi = pow(g, (q - 1) // 512, q)
    assert pow(psi, 256, q) == q - 1

    R = 1 << 320
    print(f"c0         = 0x{c0:x}  (least integer with c0^25 >= 2^1356)")
    for cc, why in rejected:
        print(f"  rejected c = 0x{cc:x}: {why}")
    print(f"c          = 0x{c:x} = {c}  (log2 c = {math.log2(c):.6f})")
    print(f"q          = {q}")
    print(f"q (hex)    = 0x{q:x}")
    print(f"log2 q     = {math.log2(q):.6f}   log2(3q) = {math.log2(3 * q):.6f}  (3q < 2^320)")
    print(f"2-adicity  = {two_adicity}   q mod 3 = {q % 3}   gcd(3, q-1) = {math.gcd(3, q - 1)}")
    print(f"primality  = Proth witness a = {g} (a^((q-1)/2) = -1 mod q); BPSW agrees")
    print(f"Q limbs    = {fmt_limbs(q)}")
    print(f"QINV       = 0x{(-pow(q, -1, 1 << 64)) % (1 << 64):016x}")
    print(f"R1         = {fmt_limbs(R % q)}")
    print(f"R2         = {fmt_limbs(R * R % q)}")
    print(f"BARRETT_M  = floor(2^448/q) = {fmt_limbs((1 << 448) // q, 3)}")
    print(f"g (QNR)    = {g}")
    print(f"PSI        = {fmt_limbs(psi)}")
    print(f"PSI (hex)  = 0x{psi:x}")
    mu = (1 << 640) // q
    print("Move ace::pq_rq (decimal u256 constants):")
    for i, l in enumerate(limbs(q)):
        print(f"  const Q{i}: u256 = {l};")
    print(f"  // MU = floor(2^640 / q), {mu.bit_length()} bits")
    for i, l in enumerate(limbs(mu, 6)):
        print(f"  const MU{i}: u256 = {l};")


if __name__ == "__main__":
    main()
