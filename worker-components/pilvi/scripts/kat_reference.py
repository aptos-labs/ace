#!/usr/bin/env python3
# Copyright (c) Aptos Labs
# SPDX-License-Identifier: Apache-2.0
"""Independent pure-Python reference for ACE-PQPRF-v1 (see ../SPEC.md).

Written from SPEC.md only (big integers, schoolbook transforms, no Montgomery, no fast
NTT, Lagrange coefficients by exact linear algebra), it re-derives every value in
test-fixtures/pilvi-dprf-kat-v1.json and (if present next to it)
test-fixtures/pilvi-dkr-c-kat-v1.json (SPEC.md §10):

    python3 kat_reference.py [path/to/pilvi-dprf-kat-v1.json]

Exit status 0 iff every vector matches.
"""
import hashlib
import json
import os
import sys
from fractions import Fraction

C = 0x4B95623E69F937  # SPEC.md §1.1: least odd c >= ceil(2^54.24) with c*2^264 + 1 prime
Q = C * 2**264 + 1
PSI = pow(3, (Q - 1) // 512, Q)  # 3 is the least quadratic non-residue mod q
PHI, RANK, LOG_P, XI, K = 256, 54, 95, 8, 32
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


# ---- §10 DKR Option C (mask-and-open) ----------------------------------------------------
DKR_DEAL_DST = b"ACE-PQPRF-v1/DKR-DUAL-DEAL"
DKR_DIGEST_DST = b"ACE-PQPRF-v1/DKR-X"
DKR_JUNK_DST = b"ACE-PQPRF-v1/KAT-DKR-JUNK"
_PTS = {}


def slot_points(i):
    """beta_i = X^{16 i} in every NTT slot j: psi^{16 i e_j}."""
    if i not in _PTS:
        _PTS[i] = [pow(PSI, (16 * i * E[j]) % 512, Q) for j in range(PHI)]
    return _PTS[i]


def eval_sharing(coeffs, i):
    """F(beta_i) for F = sum_d coeffs[d] Z^d, coeffs[d] in R_q^54 (NTT domain)."""
    pts = slot_points(i)
    out = []
    for k in range(RANK):
        row = []
        for j in range(PHI):
            acc = 0
            for d in reversed(range(len(coeffs))):
                acc = (acc * pts[j] + coeffs[d][k][j]) % Q
            row.append(acc)
        out.append(row)
    return out


def vsub(a, b):
    return [[(x - y) % Q for x, y in zip(ra, rb)] for ra, rb in zip(a, b)]


def vadd(a, b):
    return [[(x + y) % Q for x, y in zip(ra, rb)] for ra, rb in zip(a, b)]


def body(v):
    return pack([x for row in v for x in row], 319)


def sha3hex(b):
    return hashlib.sha3_256(b).hexdigest()


def lagrange(points, w):
    out = []
    for a, za in enumerate(points):
        num, den = 1, 1
        for b, zb in enumerate(points):
            if a != b:
                num = num * (w - zb) % Q
                den = den * (za - zb) % Q
        out.append(num * pow(den, -1, Q) % Q)
    return out


def check_dkr(path):
    kat = json.load(open(path))
    pr = kat["params"]
    assert pr["dual_deal_dst"].encode() == DKR_DEAL_DST and pr["digest_dst"].encode() == DKR_DIGEST_DST
    base = json.load(open(os.path.join(os.path.dirname(path), "pilvi-dprf-kat-v1.json")))
    for case in kat["cases"]:
        n, t, f = case["old"]["n"], case["old"]["t"], case["old"]["f"]
        n2, t2, f2 = case["new"]["n"], case["new"]["t"], case["new"]["f"]
        assert f == (n - 1) // 3 and t == f + 1 and f2 == (n2 - 1) // 3 and t2 == f2 + 1
        smp = Sampler(DEALER_DST, bytes.fromhex(case["old"]["seed_hex"]))
        old_coeffs = [smp.polys(RANK) for _ in range(t)]
        old_shares = [eval_sharing(old_coeffs, i) for i in range(n)]
        # Dual dealings of Q_rho: layout [c0, a_1..a_{t-1}, b_1..b_{t'-1}].
        rho = [None] * n
        bsum = [None] * n2
        rho0 = None  # the mask rho = sum_j c0_j = A(0) = B(0)
        for dj in case["dealers_q_rho"]:
            smp = Sampler(DKR_DEAL_DST, bytes.fromhex(dj["seed_hex"]))
            co = [smp.polys(RANK) for _ in range(t + t2 - 1)]
            rho0 = co[0] if rho0 is None else vadd(rho0, co[0])
            a = [co[0]] + co[1:t]
            b = [co[0]] + co[t:]
            for l, c in enumerate(co):
                limbs = b""
                for k in (0, RANK - 1):
                    for v in intt(c[k]):
                        limbs += v.to_bytes(40, "little")
                assert sha3hex(limbs) == dj["coeff_pq_rq_ring0_ring53_sha3"][l], "pq_rq export"
            for i in range(n):
                ev = eval_sharing(a, i)
                assert sha3hex(body(ev)) == dj["old_eval_body_sha3"][i]
                rho[i] = ev if rho[i] is None else vadd(rho[i], ev)
            for k in range(n2):
                ev = eval_sharing(b, k)
                assert sha3hex(body(ev)) == dj["new_eval_body_sha3"][k]
                bsum[k] = ev if bsum[k] is None else vadd(bsum[k], ev)
        # Masked opening: the old holder adds its mask share to its share, y_i = s_i + rho_i.
        y = [vadd(old_shares[i], rho[i]) for i in range(n)]
        for i, mo in enumerate(case["masked_openings"]):
            w = bytes([1, 3, i]) + body(y[i])
            assert mo["i"] == i and sha3hex(w) == mo["wire_sha3"] and w[:64].hex() == mo["wire_first64_hex"]
        # Received values, then check the claimed decoding against the §10.3 rule.
        junk, missing = case["received"]["junk_slots"], case["received"]["missing_slots"]
        recv = {}
        for i in range(n):
            if i in missing:
                continue
            recv[i] = Sampler(DKR_JUNK_DST, bytes([i])).polys(RANK) if i in junk else y[i]
        exp = case["expected"]
        bad = exp["disagreeing"]
        good = sorted(i for i in recv if i not in bad)
        assert len(good) >= t + f
        T = good[:t]
        classes = {}
        for j in range(PHI):
            classes.setdefault(E[j] % 32, []).append(j)
        x = [[0] * PHI for _ in range(RANK)]
        for r, js in classes.items():
            zT = [pow(PSI, (16 * i * r) % 512, Q) for i in T]
            lam0 = lagrange(zT, 0)
            for j in js:
                for k in range(RANK):
                    x[k][j] = sum(l * recv[i][k][j] for l, i in zip(lam0, T)) % Q
            # Every good sender agrees with the interpolated polynomial in full.
            for g in good[t:]:
                lg = lagrange(zT, pow(PSI, (16 * g * r) % 512, Q))
                ok = all(sum(l * recv[i][k][j] for l, i in zip(lg, T)) % Q == recv[g][k][j] for j in js for k in range(RANK))
                assert ok, f"good sender {g} disagrees"
        for g in bad:
            # A claimed bad sender must disagree somewhere: recompute over all slots.
            dis = False
            for r, js in classes.items():
                zT = [pow(PSI, (16 * i * r) % 512, Q) for i in T]
                lg = lagrange(zT, pow(PSI, (16 * g * r) % 512, Q))
                if any(sum(l * recv[i][k][j] for l, i in zip(lg, T)) % Q != recv[g][k][j] for j in js for k in range(RANK)):
                    dis = True
                    break
            assert dis, f"bad sender {g} actually agrees"
        # The opened value is the masked secret: x = Delta(0) = r + rho.
        assert x == vadd(old_coeffs[0], rho0), "x != r + rho"
        xb = body(x)
        assert sha3hex(xb) == exp["x_body_sha3"] and xb[:64].hex() == exp["x_body_first64_hex"]
        session = bytes.fromhex(exp["session_hex"])
        assert sha3hex(DKR_DIGEST_DST + session + xb) == exp["digest_hex"]
        # New share: subtract the mask share from the opened value, s'_k = x - B(beta_k).
        new_shares = [vsub(x, bsum[k]) for k in range(n2)]
        for k in range(n2):
            assert sha3hex(ser_share(k, new_shares[k])) == case["new_share_wire_sha3"][k], f"new share {k}"
        # PRF from t' new shares equals the base KAT's value for the same input.
        xin = bytes.fromhex(case["prf_check"]["x_hex"])
        yin = Sampler(H_DST, xin).polys(RANK)
        parts = [(k, [round_q_to_p(v) for v in intt(inner_ntt(new_shares[k], yin))]) for k in range(t2)]
        v = rec(parts).hex()
        assert v == case["prf_check"]["prf_value_hex"]
        assert any(e["x_hex"] == xin.hex() and e["prf_value_hex"] == v for e in base["end_to_end"])
        print(f"dkr (n={n},t={t}) -> (n'={n2},t'={t2}) ok")
    print("ALL DKR KAT VECTORS MATCH")


# ---- checks -----------------------------------------------------------------------------
def main():
    here = os.path.dirname(os.path.abspath(__file__))
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "../../../test-fixtures/pilvi-dprf-kat-v1.json")
    kat = json.load(open(path))
    pr = kat["params"]
    assert int(pr["q_hex"], 16) == Q and int(pr["q_dec"]) == Q and int(pr["psi_hex"], 16) == PSI
    assert pow(PSI, 256, Q) == Q - 1 and Q % 512 == 1
    assert pr["psi_generator"] == 3 and PSI == pow(pr["psi_generator"], (Q - 1) // 512, Q)
    # SPEC.md §1.1: q - 1 = c * 2^264 with c odd (2-adicity 264), and the Proth witness 3 proves
    # q prime (3^((q-1)/2) = -1 mod q, c < 2^264).
    assert (Q - 1) % 2**264 == 0 and ((Q - 1) >> 264) % 2 == 1 and pow(3, (Q - 1) // 2, Q) == Q - 1
    print("params ok")

    for case in kat["hash_input"]:
        x = bytes.fromhex(case["x_hex"])
        y = Sampler(H_DST, x).polys(RANK)
        assert [h(v) for v in y[0][:4]] == case["y_0_first4_slots_hex"]
        assert h(y[1][0]) == case["y_1_slot0_hex"]
        assert h(y[RANK - 1][PHI - 1]) == case["y_53_slot255_hex"]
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
    dkr_path = os.path.join(os.path.dirname(path), "pilvi-dkr-c-kat-v1.json")
    if os.path.exists(dkr_path):
        check_dkr(dkr_path)


if __name__ == "__main__":
    main()
