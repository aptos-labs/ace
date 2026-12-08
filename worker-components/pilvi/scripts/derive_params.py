#!/usr/bin/env python3
# Copyright (c) Aptos Labs
# SPDX-License-Identifier: Apache-2.0
"""Reproduce the frozen Pilvi dPRF field constants (see ../SPEC.md §1).

    python3 derive_params.py

Prime rule:
  c = ceil(2^(271/5))            (smallest integer with c^5 >= 2^271, i.e. c ~ 2^54.2)
  q = c * 2^264 + d              with d the smallest d ≡ 1 (mod 512) making q prime.
This gives log2 q = 318.2000 and a 5x64-bit limb layout [d, 0, 0, 0, c << 8]:
three zero middle limbs, which makes Montgomery reduction cheaper.

Root of unity rule:
  g   = smallest quadratic non-residue mod q
  psi = g^((q-1)/512) mod q      (a primitive 512-th root of unity, psi^256 = -1)

Primality is checked with Miller-Rabin over 64 fixed bases (error < 2^-128) plus a
strong Lucas test (i.e. Baillie-PSW).
"""
import math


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


def is_prime(n):
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    return miller_rabin(n, SMALL_PRIMES[:64]) and strong_lucas(n)


def limbs(x, n=5):
    return [(x >> (64 * i)) & ((1 << 64) - 1) for i in range(n)]


def fmt_limbs(x):
    return "[" + ", ".join(f"0x{l:016x}" for l in limbs(x)) + "]"


def main():
    lo, hi = 1, 1 << 60
    while lo < hi:
        m = (lo + hi) // 2
        if m**5 >= 1 << 271:
            hi = m
        else:
            lo = m + 1
    c = lo
    d = 1
    tried = 0
    while not is_prime(c * 2**264 + d):
        d += 512
        tried += 1
    q = c * 2**264 + d
    assert q % 512 == 1 and q < 2**319 and 3 * q < 2**320

    g = 2
    while pow(g, (q - 1) // 2, q) != q - 1:
        g += 1
    psi = pow(g, (q - 1) // 512, q)
    assert pow(psi, 256, q) == q - 1

    R = 1 << 320
    print(f"c          = 0x{c:x}")
    print(f"d          = 0x{d:x}  ({tried} smaller candidates rejected)")
    print(f"q          = {q}")
    print(f"q (hex)    = 0x{q:x}")
    print(f"log2 q     = {math.log2(q):.6f}")
    print(f"Q limbs    = {fmt_limbs(q)}")
    print(f"QINV       = 0x{(-pow(q, -1, 1 << 64)) % (1 << 64):016x}")
    print(f"R1         = {fmt_limbs(R % q)}")
    print(f"R2         = {fmt_limbs(R * R % q)}")
    print(f"g (QNR)    = {g}")
    print(f"PSI        = {fmt_limbs(psi)}")
    print(f"PSI (hex)  = 0x{psi:x}")


if __name__ == "__main__":
    main()
