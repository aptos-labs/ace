#!/usr/bin/env python3
# Copyright (c) Aptos Labs
# SPDX-License-Identifier: Apache-2.0
"""Independent pure-Python reference for the pq_vss dealing KAT (../SPEC.md §11).

Written from SPEC.md §11 and the Move sources (`ace::pq_vss`, `ace::pq_rq`), with big
integers, its own radix-2 transforms and no Montgomery arithmetic. For every case of
test-fixtures/pq-vss-dealing-kat-v1.json it:
  1. checks this file's pq_rq mirror against the known answers pinned in the Move tests;
  2. re-derives the whole dealing from (dealing seed, session): commitments, challenge,
     z, z_hash, every plaintext, every share (via NTT-domain Horner evaluation of the seeded
     dual polynomial, a different path from the rotations), the X-Wing eseeds and all
     entry-function arguments;
  3. replays the recorded reveal exactly as the chain does (chunk rules, commitment and the
     Pi_LA relation via eval_at_root / eval_at_root_split) on the recorded z.

    python3 vss_reference.py [path/to/pq-vss-dealing-kat-v1.json]

Exit status 0 iff every vector matches.
"""
import hashlib
import json
import os
import sys

from kat_reference import (
    DKR_DEAL_DST,
    PHI,
    PSI,
    Q,
    RANK,
    Sampler,
    E,
    eval_sharing,
    intt as intt_schoolbook,
    ser_share,
)

DOMAIN_COMMIT = b"ACE-PQVSS-v1/commit"
DOMAIN_CHALLENGE = b"ACE-PQVSS-v1/challenge"
DOMAIN_DUAL_CHALLENGE = b"ACE-PQVSS-v1/dual-challenge"
DOMAIN_Z_HASH = b"ACE-PQVSS-v1/z-hash"
DEAL_POLY_DST = b"ACE-PQVSS-v1/deal/poly"
DEAL_MASK_DST = b"ACE-PQVSS-v1/deal/mask"
DEAL_SALT_DST = b"ACE-PQVSS-v1/deal/salt"
DEAL_ESEED_DST = b"ACE-PQVSS-v1/deal/xwing-eseed"
OPENING_ELEMENTS, MAX_PER_TX = 50, 5
M64 = 2**64 - 1


def sha3(b):
    return hashlib.sha3_256(b).digest()


def u64(x):
    return x.to_bytes(8, "little")


def uleb(x):
    out = b""
    while True:
        b = x & 0x7F
        x >>= 7
        if x == 0:
            return out + bytes([b])
        out += bytes([b | 0x80])


# ---- pq_rq element <-> integers ---------------------------------------------------------
def limbs(coeffs):
    out = []
    for c in coeffs:
        assert 0 <= c < Q
        out += [(c >> (64 * i)) & M64 for i in range(5)]
    return out


def coeffs_of(lim):
    assert len(lim) == 1280
    out = []
    for j in range(PHI):
        c = sum(lim[5 * j + i] << (64 * i) for i in range(5))
        assert c < Q, "non-canonical"
        out.append(c)
    return out


def elem_bytes(coeffs):
    return b"".join(c.to_bytes(40, "little") for c in coeffs)


def elem_bcs(coeffs):
    return uleb(1280) + elem_bytes(coeffs)


def elems_bcs(v):
    return uleb(len(v)) + b"".join(elem_bcs(e) for e in v)


def elem_from_hex(hx):
    raw = bytes.fromhex(hx)
    assert len(raw) == 10240
    return coeffs_of([int.from_bytes(raw[8 * i : 8 * i + 8], "little") for i in range(1280)])


# ---- pq_rq mirror (Move semantics) ------------------------------------------------------
def add_rotated(out, src, shift):
    shift %= 512
    neg_all = shift >= PHI
    if neg_all:
        shift -= PHI
    for j in range(PHI):
        dst = j + shift
        wrapped = dst >= PHI
        if wrapped:
            dst -= PHI
        out[dst] = (out[dst] - src[j]) % Q if neg_all != wrapped else (out[dst] + src[j]) % Q


def eval_at_root(z, i):
    out = [0] * PHI
    for l, e in enumerate(z):
        add_rotated(out, e, 16 * i * l)
    return out


def eval_at_root_split(z, tail_start, num, i):
    return eval_at_root([z[0]] + [z[tail_start + l - 1] for l in range(1, num)], i)


def xorshift(x):
    x ^= (x << 13) & M64
    x ^= x >> 7
    return x ^ ((x << 17) & M64)


def test_element(seed):
    x, out = seed, []
    q4 = Q >> 256
    for _ in range(PHI):
        for _ in range(4):
            x = xorshift(x)
            out.append(x)
        x = xorshift(x)
        out.append(x % q4)
    return coeffs_of(out)


def check_move_known_answers():
    def coeff(e, j):
        return [(e[j] >> (64 * i)) & M64 for i in range(5)]

    z = [test_element(s) for s in (1, 2, 3)]
    assert coeff(eval_at_root(z, 3), 100) == [
        10179832407959111053, 7839199355171761573, 12996805528504262719,
        5869246003208072526, 3232625944808110301,
    ]
    assert coeff(eval_at_root(z, 17), 255) == [
        17761782808030950833, 6500917303221886044, 14280942492517277859,
        7022124054915561631, 2488644143748962860,
    ]
    zz = [test_element(s) for s in (4, 5, 6, 7)]
    assert eval_at_root_split(zz, 3, 2, 19) == eval_at_root([zz[0], zz[3]], 19)
    a = [test_element(1), test_element(2)]
    d0 = 2**256 - 1
    d1 = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF
    acc = [(d0 * x + d1 * y) % Q for x, y in zip(*a)]
    assert coeff(acc, 0) == [
        10196656491382489010, 13236229488346100893, 15796962111668929649,
        17062937376043035837, 2160206873756341556,
    ]
    session = bytes(30) + b"\xde\xad"
    zh = sha3(DOMAIN_Z_HASH + session + elems_bcs(a)).hex()
    assert zh == "53cf608ea85d83735a2ecfd06f12eb53033bc58a7b6f3ea859b95de060b4c466"
    print("Move pq_rq / pq_vss known answers ok")


# ---- own radix-2 transforms --------------------------------------------------------------
# NTT slot j holds a(psi^{E[j]}), E[j] = 2 brv8(j) + 1 (SPEC.md §1.2). With w = psi^2:
# a(psi^{2k+1}) = sum_m (a_m psi^m) w^{k m}, so the NTT is a twisted size-256 DFT read in
# bit-reversed order.
W = PSI * PSI % Q
BRV = [int(format(j, "08b")[::-1], 2) for j in range(PHI)]
PSI_POW = [pow(PSI, m, Q) for m in range(PHI)]
PSI_INV_POW = [pow(PSI, -m, Q) for m in range(PHI)]
INV256 = pow(PHI, -1, Q)


def dft(v, w):
    n = len(v)
    if n == 1:
        return v[:]
    even, odd = dft(v[0::2], w * w % Q), dft(v[1::2], w * w % Q)
    out, wk = [0] * n, 1
    for k in range(n // 2):
        t = wk * odd[k] % Q
        out[k], out[k + n // 2] = (even[k] + t) % Q, (even[k] - t) % Q
        wk = wk * w % Q
    return out


def ntt(a):
    big = dft([a[m] * PSI_POW[m] % Q for m in range(PHI)], W)
    return [big[BRV[j]] for j in range(PHI)]


def intt(ah):
    big = [0] * PHI
    for j in range(PHI):
        big[BRV[j]] = ah[j]
    v = dft(big, pow(W, -1, Q))
    return [v[m] * INV256 % Q * PSI_INV_POW[m] % Q for m in range(PHI)]


# ---- the dealing (SPEC.md §11.3) ---------------------------------------------------------
def layout(case):
    n, t = case["n"], case["t"]
    if case["mode"] == "single":
        return n, t, 0, 1, t
    n_new, t_new = case["n_new"], case["t_new"]
    return n, t, n_new, t_new, t + t_new - 1


def locate(case, p):
    n, t, n_new, t_new, _ = layout(case)
    if case["mode"] == "single":
        return "single", p, list(range(t))
    if p < n:
        return "old", p, list(range(t))
    return "new", p - n, [0] + list(range(t, t + t_new - 1))


def challenge(case, session, commitments):
    n, t, n_new, t_new, _ = layout(case)
    if case["mode"] == "single":
        pre = DOMAIN_CHALLENGE + session
    else:
        pre = DOMAIN_DUAL_CHALLENGE + session + u64(n) + u64(n_new) + u64(t) + u64(t_new)
    seed = sha3(pre + b"".join(commitments))
    d = [int.from_bytes(sha3(seed + u64(m)), "little") for m in range(RANK)] + [1]
    return seed, d


def commitment(session, p, salt, opening):
    leaves = b"".join(sha3(elem_bcs(e)) for e in opening)
    return sha3(DOMAIN_COMMIT + session + u64(p) + salt + leaves)


def args(*a):
    return [x.hex() for x in a]


def check_case(case):
    name = case["name"]
    session = bytes.fromhex(case["session_hex"])
    seed = bytes.fromhex(case["dealing_seed_hex"])
    n, t, n_new, t_new, L = layout(case)
    n_pos = n + n_new

    poly_seed = sha3(DEAL_POLY_DST + seed + session)
    s = Sampler(DKR_DEAL_DST, poly_seed)
    secret_ntt = [s.polys(RANK) for _ in range(L)]  # [l][m][j], layout order
    secret = [[intt(p) for p in coef] for coef in secret_ntt]
    mask = Sampler(DEAL_MASK_DST, seed + session).polys(L)

    openings, salts, commitments = [], [], []
    for p in range(n_pos):
        seg, idx, cols = locate(case, p)
        op = [eval_at_root([secret[l][m] for l in cols], idx) for m in range(RANK)]
        op.append(eval_at_root([mask[l] for l in cols], idx))
        salt = sha3(DEAL_SALT_DST + seed + session + u64(p))
        openings.append(op)
        salts.append(salt)
        commitments.append(commitment(session, p, salt, op))
    assert [c.hex() for c in commitments] == case["commitments_hex"], name

    cseed, d = challenge(case, session, commitments)
    assert cseed.hex() == case["challenge_seed_hex"], name
    assert [str(x) for x in d] == case["challenge_scalars_dec"], name
    z = []
    for l in range(L):
        acc = mask[l][:]
        for m in range(RANK):
            dm = d[m]
            acc = [(a + dm * f) % Q for a, f in zip(acc, secret[l][m])]
        z.append(acc)
    assert [elem_bytes(e).hex() for e in z] == case["z_elements_hex"], name
    zh = sha3(DOMAIN_Z_HASH + session + elems_bcs(z))
    assert zh.hex() == case["z_hash_hex"], name

    mode = 0 if case["mode"] == "single" else 1
    for p, rec in enumerate(case["positions"]):
        seg, idx, cols = locate(case, p)
        assert (rec["position"], rec["segment"], rec["index"]) == (p, seg, idx), name
        assert rec["salt_hex"] == salts[p].hex()
        pt = (
            bytes([1, mode]) + session
            + b"".join(u64(v) for v in (p, n, t, n_new, 0 if mode == 0 else t_new))
            + salts[p] + elems_bcs(openings[p]) + elems_bcs(z)
        )
        assert rec["plaintext_len"] == len(pt), name
        assert rec["plaintext_sha3"] == sha3(pt).hex(), (name, p)
        # Share in pilvi's representation, via NTT-domain Horner on the seeded coefficients.
        share = eval_sharing([secret_ntt[l] for l in cols], idx)
        assert share == [ntt(e) for e in openings[p][:RANK]], (name, p)
        assert rec["share_wire_sha3"] == sha3(ser_share(idx, share)).hex(), (name, p)
        eseed = hashlib.shake_256(DEAL_ESEED_DST + seed + session + u64(p)).digest(64)
        assert rec["xwing_eseed_hex"] == eseed.hex(), (name, p)

    # Entry-function arguments.
    ups = []
    for i in range(0, L, MAX_PER_TX):
        chunk = z[i : i + MAX_PER_TX]
        ups.append({"element_start": i, "bcs_args_hex": args(session, u64(i), elems_bcs(chunk))})
    assert ups == case["z_upload_calls"], name
    ct = [sha3(u64(p)) for p in range(n_pos)]
    assert [c.hex() for c in ct] == case["dummy_ct_digests_hex"]
    vec_digests = lambda v: uleb(len(v)) + b"".join(uleb(32) + x for x in v)  # noqa: E731
    commit_args = args(session, vec_digests(commitments), vec_digests(ct), uleb(32) + zh)
    assert commit_args == case["commit_bcs_args_hex"], name
    rp = case["reveal"]["position"]
    calls = []
    for i in range(0, OPENING_ELEMENTS, MAX_PER_TX):
        salt = salts[rp] if i == 0 else b""
        chunk = openings[rp][i : i + MAX_PER_TX]
        calls.append({
            "element_start": i,
            "bcs_args_hex": args(session, u64(rp), u64(i), uleb(len(salt)) + salt, elems_bcs(chunk)),
        })
    assert calls == case["reveal"]["calls"], name
    print(f"{name}: dealing re-derived ({n_pos} positions, z of {L}) ok")


def replay_reveal_on_chain(case):
    """What pq_vss does with the recorded z uploads and reveal calls (no dealer secrets)."""
    name = case["name"]
    session = bytes.fromhex(case["session_hex"])
    n, t, n_new, t_new, L = layout(case)
    commitments = [bytes.fromhex(c) for c in case["commitments_hex"]]
    _, d = challenge(case, session, commitments)

    def parse_elems(b):
        cnt, off, out = b[0], 1, []
        assert 0 < cnt <= MAX_PER_TX
        for _ in range(cnt):
            assert b[off : off + 2] == b"\x80\x0a"
            raw = b[off + 2 : off + 2 + 10240]
            out.append(coeffs_of([int.from_bytes(raw[8 * i : 8 * i + 8], "little") for i in range(1280)]))
            off += 10242
        assert off == len(b)
        return out

    z = []
    for call in case["z_upload_calls"]:
        a = [bytes.fromhex(x) for x in call["bcs_args_hex"]]
        assert a[0] == session and int.from_bytes(a[1], "little") == len(z)
        z += parse_elems(a[2])
    assert len(z) == L
    assert [elem_from_hex(x) for x in case["z_elements_hex"]] == z
    assert sha3(DOMAIN_Z_HASH + session + elems_bcs(z)).hex() == case["z_hash_hex"], name

    p = case["reveal"]["position"]
    salt, elems = None, []
    for k, call in enumerate(case["reveal"]["calls"]):
        a = [bytes.fromhex(x) for x in call["bcs_args_hex"]]
        assert a[0] == session and int.from_bytes(a[1], "little") == p
        assert int.from_bytes(a[2], "little") == len(elems)
        if k == 0:
            assert a[3][0] == 32 and len(a[3]) == 33
            salt = a[3][1:]
        else:
            assert a[3] == b"\x00"
        elems += parse_elems(a[4])
    assert len(elems) == OPENING_ELEMENTS
    assert commitment(session, p, salt, elems) == commitments[p], name
    acc = elems[RANK][:]
    for m in range(RANK):
        acc = [(a + d[m] * e) % Q for a, e in zip(acc, elems[m])]
    if case["mode"] == "single":
        expect = eval_at_root(z, p)
    elif p < n:
        expect = eval_at_root_split(z, 1, t, p)
    else:
        expect = eval_at_root_split(z, t, t_new, p - n)
    assert acc == expect, name
    print(f"{name}: reveal of position {p} accepted by the chain's checks")


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "../../../test-fixtures/pq-vss-dealing-kat-v1.json"
    )
    check_move_known_answers()
    v = [(7 * j * j + 3) % Q for j in range(PHI)]
    assert intt(v) == intt_schoolbook(v) and intt(ntt(v)) == v
    kat = json.load(open(path))
    assert kat["version"] == "ACE-PQVSS-v1"
    for case in kat["cases"]:
        check_case(case)
        replay_reveal_on_chain(case)
    print("ALL PQ-VSS KAT VECTORS MATCH")


if __name__ == "__main__":
    main()
