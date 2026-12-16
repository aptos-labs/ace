// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Versioned, bit-packed wire formats for shares and partials (SPEC.md §4).
//!
//! Every object starts with a 3-byte header `version ‖ kind ‖ idx`. The body is a little-endian
//! bit stream: value bit b of element e goes to stream bit e·w + b, and stream bit i is bit
//! (i mod 8) of byte i/8. Neither body has padding bits (54·256·319 and 256·95 are multiples
//! of 8). Decoders are strict: exact length, known version and kind, idx < 20, and every share
//! element canonical (< q).

use crate::field::{lt_limbs, Fq, Limbs, LIMBS, Q};
use crate::prf::{Partial, Share};
use crate::ring::{Poly, PHI, ZERO_POLY};
use crate::{Error, LOG_P, MAX_N, RANK};
use zeroize::{Zeroize, Zeroizing};

/// Wire-format version for the ACE-PQPRF-v1 parameter set.
pub const WIRE_VERSION: u8 = 0x01;
/// Object kind byte: key share.
pub const KIND_SHARE: u8 = 0x01;
/// Object kind byte: partial evaluation.
pub const KIND_PARTIAL: u8 = 0x02;
/// Object kind byte: DKR masked opening y_i = s_i + ρ_i (SPEC.md §10.2).
pub const KIND_MASKED_OPENING: u8 = 0x03;
/// Header length (version, kind, idx).
pub const HEADER_LEN: usize = 3;
/// Bits per packed Z_q element (q < 2^319).
pub const Q_BITS: usize = 319;
/// Module-element body length: 54·256·319 / 8 = 551,232.
pub const MODULE_BODY_LEN: usize = RANK * PHI * Q_BITS / 8;
/// Share body length (a module-element body).
pub const SHARE_BODY_LEN: usize = MODULE_BODY_LEN;
/// Full serialized share length.
pub const SHARE_LEN: usize = HEADER_LEN + SHARE_BODY_LEN;
/// Partial body length: 256·95 / 8 = 3040.
pub const PARTIAL_BODY_LEN: usize = PHI * LOG_P as usize / 8;
/// Full serialized partial length.
pub const PARTIAL_LEN: usize = HEADER_LEN + PARTIAL_BODY_LEN;

const _: () = assert!((RANK * PHI * Q_BITS).is_multiple_of(8));
const _: () = assert!((PHI * LOG_P as usize).is_multiple_of(8));
const _: () = assert!(PARTIAL_BODY_LEN == 3040);

struct BitWriter {
    out: Vec<u8>,
    acc: u128,
    nacc: u32,
}
impl BitWriter {
    fn new(cap: usize) -> Self {
        BitWriter {
            out: Vec::with_capacity(cap),
            acc: 0,
            nacc: 0,
        }
    }
    /// Append the low `nbits` (≤ 64) of v.
    fn put(&mut self, v: u64, nbits: u32) {
        let v = if nbits == 64 {
            v
        } else {
            v & ((1u64 << nbits) - 1)
        };
        self.acc |= (v as u128) << self.nacc;
        self.nacc += nbits;
        while self.nacc >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.nacc -= 8;
        }
    }
    fn finish(mut self) -> Vec<u8> {
        debug_assert_eq!(self.nacc, 0);
        self.acc.zeroize();
        core::mem::take(&mut self.out)
    }
}
impl Drop for BitWriter {
    fn drop(&mut self) {
        self.acc.zeroize();
    }
}

struct BitReader<'a> {
    inp: &'a [u8],
    pos: usize,
    acc: u128,
    nacc: u32,
}
impl<'a> BitReader<'a> {
    fn new(inp: &'a [u8]) -> Self {
        BitReader {
            inp,
            pos: 0,
            acc: 0,
            nacc: 0,
        }
    }
    /// Read `nbits` (≤ 64). The caller guarantees enough input.
    fn get(&mut self, nbits: u32) -> u64 {
        while self.nacc < nbits {
            self.acc |= (self.inp[self.pos] as u128) << self.nacc;
            self.pos += 1;
            self.nacc += 8;
        }
        let v = if nbits == 64 {
            self.acc as u64
        } else {
            (self.acc as u64) & ((1u64 << nbits) - 1)
        };
        self.acc >>= nbits;
        self.nacc -= nbits;
        v
    }
}
impl Drop for BitReader<'_> {
    fn drop(&mut self) {
        self.acc.zeroize();
    }
}

fn put_element(w: &mut BitWriter, l: &Limbs) {
    let mut left = Q_BITS;
    for &x in l.iter() {
        let b = left.min(64);
        w.put(x, b as u32);
        left -= b;
    }
}

fn get_element(r: &mut BitReader<'_>) -> Limbs {
    let mut l = [0u64; LIMBS];
    let mut left = Q_BITS;
    for li in l.iter_mut() {
        let b = left.min(64);
        *li = r.get(b as u32);
        left -= b;
    }
    l
}

fn check_header(b: &[u8], kind: u8, len: usize) -> Result<u8, Error> {
    if b.len() != len {
        return Err(Error::Malformed("wrong length"));
    }
    if b[0] != WIRE_VERSION {
        return Err(Error::UnsupportedVersion(b[0]));
    }
    if b[1] != kind {
        return Err(Error::Malformed("wrong object kind"));
    }
    if b[2] as usize >= MAX_N {
        return Err(Error::InvalidIndex(b[2]));
    }
    Ok(b[2])
}

/// Append the module-element body (SPEC.md §4): 54·256 canonical NTT-domain elements of 319
/// bits each, ring element k outer, NTT slot j inner.
fn put_module_body(w: &mut BitWriter, v: &[Poly]) {
    debug_assert_eq!(v.len(), RANK);
    for poly in v {
        for x in poly.iter() {
            let mut c = x.to_canonical();
            put_element(w, &c);
            c.zeroize();
        }
    }
}

/// Parse a module-element body (exactly `MODULE_BODY_LEN` bytes, every element < q).
fn get_module_body(b: &[u8]) -> Result<Vec<Poly>, Error> {
    debug_assert_eq!(b.len(), MODULE_BODY_LEN);
    let mut r = BitReader::new(b);
    let mut v = vec![ZERO_POLY; RANK];
    let mut ok = subtle::Choice::from(1u8);
    for poly in v.iter_mut() {
        for x in poly.iter_mut() {
            let mut l = get_element(&mut r);
            ok &= lt_limbs(&l, &Q);
            *x = Fq::from_canonical(&l);
            l.zeroize();
        }
    }
    if !bool::from(ok) {
        return Err(Error::Malformed("non-canonical element"));
    }
    Ok(v)
}

/// Headerless module-element body of `v` (551,232 bytes). Zeroized on drop.
pub(crate) fn module_body(v: &[Poly]) -> Zeroizing<Vec<u8>> {
    let mut w = BitWriter::new(MODULE_BODY_LEN);
    put_module_body(&mut w, v);
    Zeroizing::new(w.finish())
}

pub(crate) fn module_from_body(b: &[u8]) -> Result<Vec<Poly>, Error> {
    if b.len() != MODULE_BODY_LEN {
        return Err(Error::Malformed("wrong length"));
    }
    get_module_body(b)
}

fn serialize_indexed(kind: u8, share: &Share) -> Zeroizing<Vec<u8>> {
    let mut w = BitWriter::new(SHARE_LEN);
    w.put(WIRE_VERSION as u64, 8);
    w.put(kind as u64, 8);
    w.put(share.idx as u64, 8);
    put_module_body(&mut w, &share.s);
    Zeroizing::new(w.finish())
}

fn deserialize_indexed(kind: u8, b: &[u8]) -> Result<Share, Error> {
    let idx = check_header(b, kind, SHARE_LEN)?;
    let s = get_module_body(&b[HEADER_LEN..])?;
    Ok(Share { idx, s })
}

/// Serialize a share: header ‖ 54·256 canonical NTT-domain elements of 319 bits each,
/// ring element k outer, NTT slot j inner. 551,235 bytes. The buffer holds secret material
/// and is zeroized on drop.
pub fn serialize_share(share: &Share) -> Zeroizing<Vec<u8>> {
    serialize_indexed(KIND_SHARE, share)
}

/// Strict inverse of [`serialize_share`].
pub fn deserialize_share(b: &[u8]) -> Result<Share, Error> {
    deserialize_indexed(KIND_SHARE, b)
}

/// Serialize a DKR masked opening y_i (SPEC.md §10.2): same layout as a share, kind 0x03,
/// header index = old committee slot i. 551,235 bytes.
pub fn serialize_masked_opening(y: &Share) -> Vec<u8> {
    serialize_indexed(KIND_MASKED_OPENING, y).to_vec()
}

/// Strict inverse of [`serialize_masked_opening`].
pub fn deserialize_masked_opening(b: &[u8]) -> Result<Share, Error> {
    deserialize_indexed(KIND_MASKED_OPENING, b)
}

/// Serialize a partial: header ‖ 256 coefficients of 95 bits = 3 + 3040 bytes.
pub fn serialize_partial(idx: u8, p: &Partial) -> Vec<u8> {
    let mut w = BitWriter::new(PARTIAL_LEN);
    w.put(WIRE_VERSION as u64, 8);
    w.put(KIND_PARTIAL as u64, 8);
    w.put(idx as u64, 8);
    for &c in p.c.iter() {
        w.put(c as u64, 64);
        w.put((c >> 64) as u64, LOG_P - 64);
    }
    w.finish()
}

/// Strict inverse of [`serialize_partial`]; returns (committee slot, partial).
pub fn deserialize_partial(b: &[u8]) -> Result<(u8, Partial), Error> {
    let idx = check_header(b, KIND_PARTIAL, PARTIAL_LEN)?;
    let mut r = BitReader::new(&b[HEADER_LEN..]);
    let mut c = [0u128; PHI];
    for x in c.iter_mut() {
        let lo = r.get(64) as u128;
        let hi = r.get(LOG_P - 64) as u128;
        *x = lo | (hi << 64);
    }
    Ok((idx, Partial { c }))
}
