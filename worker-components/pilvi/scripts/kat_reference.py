#!/usr/bin/env python3
# Copyright (c) Aptos Labs
# SPDX-License-Identifier: Apache-2.0
"""Independent pure-Python reference for ACE-PQPRF-v1 (see ../SPEC.md).

Written from SPEC.md only (big integers, schoolbook transforms, no Montgomery, no fast
NTT, Lagrange coefficients by exact linear algebra), it re-derives every value in
test-fixtures/pilvi-dprf-kat-v1.json:

    python3 kat_reference.py [path/to/pilvi-dprf-kat-v1.json]

Exit status 0 iff every vector matches.
"""
import hashlib
import json
import os
import sys
from fractions import Fraction

C = 0x4984461AEB99D3
Q = C * 2**264 + 0xF001
PSI = pow(7, (Q - 1) // 512, Q)
PHI, RANK, LOG_P, XI, K = 256, 49, 95, 8, 32
P = 2**LOG_P
H_DST = b"ACE-PQPRF-v1/H"
KDF_DST = b"ACE-PQPRF-v1/KDF"
DEALER_DST = b"ACE-PQPRF-v1/TEST-DEALER"


def h(x):
    return format(x, "x")


# ---- §2 sampler -------------------------------------------------------------------------
class Sampler:
    def __init__(self, dst, msg):
        self.x = hashlib.shake_256(dst + msg)
        self.buf = b""
        self.n = 0  # bytes consumed

    def _chunk(self):
        # hashlib's SHAKE has no streaming reader: squeeze a longer prefix when needed.
        if self.n + 40 > len(self.buf):
            self.buf = self.x.digest(max(2 * len(self.buf), 1 << 16))
        c = self.buf[self.n : self.n + 40]
        self.n += 40
        return c

    def next(self):
        while True:
            v = int.from_bytes(self._chunk(), "little")
            if v < 3 * Q:
                return v % Q

    def polys(self, count):
        return [[self.next() for _ in range(PHI)] for _ in range(count)]


def brv8(j):
    return int(format(j, "08b")[::-1], 2)


E = [2 * brv8(j) + 1 for j in range(PHI)]  # §1.2 slot exponents
INV256 = pow(PHI, -1, Q)
# INTT matrix rows computed lazily: z[m] = 1/256 Σ_j ẑ[j] ψ^{-e_j m}
PSI_INV = pow(PSI, -1, Q)
PSI_INV_POW = [pow(PSI_INV, e, Q) for e in range(512)]


def intt(zh):
    out = []
    for m in range(PHI):
        acc = 0
        for j in range(PHI):
            acc += zh[j] * PSI_INV_POW[(E[j] * m) % 512]
        out.append(acc * INV256 % Q)
    return out


def inner_ntt(a, y):
    return [sum(a[k][j] * y[k][j] for k in range(RANK)) % Q for j in range(PHI)]


# ---- §3 rounding ------------------------------------------------------------------------
def round_q_to_p(a):
    return ((a * P + (Q - 1) // 2) // Q) % P


def round_q_to_u_direct(a):
    z = (XI * a) % Q
    return ((z * 2 + (Q - 1) // 2) // Q) % 2


def round_p_to_u(v):
    return ((v + 2**93) % P) >> 94


def bits_to_bytes(bits):
    out = bytearray(32)
    for j, b in enumerate(bits):
        out[j // 8] |= (b & 1) << (j % 8)
    return bytes(out)


# ---- §3.3 Lagrange coefficients in Z[ζ_32] = Z[Y]/(Y^16+1), Y = X^16 ---------------------
def ymul(a, b):
    r = [0] * 16
    for i in range(16):
        for j in range(16):
            if i + j < 16:
                r[i + j] += a[i] * b[j]
            else:
                r[i + j - 16] -= a[i] * b[j]
    return r


def ymono(e):
    e %= 32
    r = [0] * 16
    if e < 16:
        r[e] = 1
    else:
        r[e - 16] = -1
    return r


def yinv(a):
    """Inverse of a in Q[Y]/(Y^16+1) by Gaussian elimination on the multiplication matrix."""
    M = [[Fraction(0)] * 16 for _ in range(16)]
    for col in range(16):
        prod = ymul(a, ymono(col))
        for row in range(16):
            M[row][col] = Fraction(prod[row])
    rhs = [Fraction(1)] + [Fraction(0)] * 15
    A = [M[r] + [rhs[r]] for r in range(16)]
    for c in range(16):
        piv = next(r for r in range(c, 16) if A[r][c] != 0)
        A[c], A[piv] = A[piv], A[c]
        pv = A[c][c]
        A[c] = [x / pv for x in A[c]]
        for r in range(16):
            if r != c and A[r][c] != 0:
                f = A[r][c]
                A[r] = [x - f * y for x, y in zip(A[r], A[c])]
    return [A[r][16] for r in range(16)]


def xi_lambda(i, s):
    acc = [Fraction(XI)] + [Fraction(0)] * 15
    for k in s:
        if k != i:
            one_minus = [1] + [0] * 15
            one_minus = [u - v for u, v in zip(one_minus, ymono(i - k))]
            inv = yinv(one_minus)
            r = [Fraction(0)] * 16
            for a in range(16):
                for b in range(16):
                    if a + b < 16:
                        r[a + b] += acc[a] * inv[b]
                    else:
                        r[a + b - 16] -= acc[a] * inv[b]
            acc = r
    assert all(c.denominator == 1 for c in acc), "ξλ not integral"
    return [int(c) % P for c in acc]


def rec(parts):
    """parts: list of (idx, coeff list). Σ ξλ_i·c_i in Z_p[X]/(X^256+1), then ⌊·⌉_2."""
    s = [i for i, _ in parts]
    acc = [0] * PHI
    for i, c in parts:
        l = xi_lambda(i, s)
        for m in range(16):
            if l[m] == 0:
                continue
            sh = 16 * m
            for j in range(PHI):
                if j + sh < PHI:
                    acc[j + sh] += l[m] * c[j]
                else:
                    acc[j + sh - PHI] -= l[m] * c[j]
    return bits_to_bytes([round_p_to_u(a % P) for a in acc])


# ---- §4 serialization -------------------------------------------------------------------
def pack(values, width):
    acc, n, out = 0, 0, bytearray()
    for v in values:
        assert 0 <= v < 2**width
        acc |= v << n
        n += width
        while n >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            n -= 8
    assert n == 0
    return bytes(out)


def unpack(b, width, count):
    x = int.from_bytes(b, "little")
    return [(x >> (width * i)) & (2**width - 1) for i in range(count)]


def ser_share(idx, s):
    return bytes([1, 1, idx]) + pack([v for poly in s for v in poly], 319)


def ser_partial(idx, c):
    return bytes([1, 2, idx]) + pack(c, LOG_P)


# ---- §5 robust decoding ----------------------------------------------------------------
def combinations(items, k):
    if k == 0:
        yield []
        return
    for i in range(len(items) - k + 1):
        for rest in combinations(items[i + 1 :], k - 1):
            yield [items[i]] + rest


def robust_decode(responses, n, t, f):
    """Output V iff some (t+f)-subset S of the responses has every t-subset reconstruct to V."""
    memo = {}
    for S in combinations(list(range(len(responses))), t + f):
        vals = set()
        for T in combinations(S, t):
            key = tuple(T)
            if key not in memo:
                memo[key] = rec([responses[j] for j in T])
            vals.add(memo[key])
            if len(vals) > 1:
                break
        if len(vals) == 1:
            return vals.pop()
    return None


# ---- checks -----------------------------------------------------------------------------
def main():
    here = os.path.dirname(os.path.abspath(__file__))
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "../../../test-fixtures/pilvi-dprf-kat-v1.json")
    kat = json.load(open(path))
    pr = kat["params"]
    assert int(pr["q_hex"], 16) == Q and int(pr["q_dec"]) == Q and int(pr["psi_hex"], 16) == PSI
    assert pow(PSI, 256, Q) == Q - 1 and Q % 512 == 1
    print("params ok")

    for case in kat["hash_input"]:
        x = bytes.fromhex(case["x_hex"])
        y = Sampler(H_DST, x).polys(RANK)
        assert [h(v) for v in y[0][:4]] == case["y_0_first4_slots_hex"]
        assert h(y[1][0]) == case["y_1_slot0_hex"]
        assert h(y[RANK - 1][PHI - 1]) == case["y_48_slot255_hex"]
        allb = b"".join(v.to_bytes(40, "little") for poly in y for v in poly)
        assert hashlib.sha3_256(allb).hexdigest() == case["y_all_le40_sha3_256"]
    print("hash_input ok")

    r = kat["rounding"]
    for c in r["q_to_p"]:
        assert h(round_q_to_p(int(c["a_hex"], 16))) == c["round_p_hex"], c
    for c in r["q_to_u_direct"]:
        assert round_q_to_u_direct(int(c["a_hex"], 16)) == c["round_u_of_8a"], c
    for c in r["p_to_u"]:
        assert round_p_to_u(int(c["v_hex"], 16)) == c["round_u"], c
    print("rounding ok")

    for c in kat["xi_lambda"]:
        assert [h(v) for v in xi_lambda(c["i"], c["set"])] == c["coeffs_x16m_mod_p_hex"], c
    print("xi_lambda ok")

    for case in kat["end_to_end"]:
        n, t, f = case["n"], case["t"], case["f"]
        assert f == (n - 1) // 3 and t == f + 1
        smp = Sampler(DEALER_DST, bytes.fromhex(case["seed_hex"]))
        coeffs = [smp.polys(RANK) for _ in range(t)]
        x = bytes.fromhex(case["x_hex"])
        y = Sampler(H_DST, x).polys(RANK)
        partials = []
        for i in range(n):
            pts = [pow(PSI, (16 * i * E[j]) % 512, Q) for j in range(PHI)]
            s = [[sum(coeffs[d][k][j] * pow(pts[j], d, Q) for d in range(t)) % Q for j in range(PHI)] for k in range(RANK)]
            sb = ser_share(i, s)
            assert hashlib.sha3_256(sb).hexdigest() == case["share_sha3_256"][i], f"share {i}"
            if i == 0:
                assert sb[:64].hex() == case["share0_first_bytes_hex"]
            z = intt(inner_ntt(s, y))
            c = [round_q_to_p(v) for v in z]
            assert ser_partial(i, c).hex() == case["partials_hex"][i], f"partial {i}"
            partials.append((i, c))
        # Partial wire decoding.
        for i, hx in enumerate(case["partials_hex"]):
            b = bytes.fromhex(hx)
            assert b[:3] == bytes([1, 2, i]) and len(b) == 3043
            assert unpack(b[3:], LOG_P, PHI) == partials[i][1]
        # Direct PRF.
        z = intt(inner_ntt(coeffs[0], y))
        direct = bits_to_bytes([round_q_to_u_direct(v) for v in z])
        assert direct.hex() == case["prf_value_hex"]
        for sub in case["subset_reconstructions"]:
            assert rec([partials[j] for j in sub["set"]]).hex() == sub["prf_value_hex"]
        out = hashlib.sha3_256(KDF_DST + direct + x).hexdigest()
        assert out == case["output_hex"]
        print(f"end_to_end (n={n}, t={t}) ok")
    for case in kat["robust_decode"]:
        resp = []
        for hx in case["responses_hex"]:
            b = bytes.fromhex(hx)
            resp.append((b[2], unpack(b[3:], LOG_P, PHI)))
        v = robust_decode(resp, case["n"], case["t"], case["f"])
        exp = case["expected"]
        if "error" in exp:
            assert v is None, case["label"]
        else:
            assert v is not None and v.hex() == exp["prf_value_hex"], case["label"]
        print(f"robust_decode (n={case['n']}): {case['label']} ok")
    print("ALL KAT VECTORS MATCH")


if __name__ == "__main__":
    main()
