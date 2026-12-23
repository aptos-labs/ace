// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! State-view tests: decoding `network::state_view_bcs` and `core::handoff()` (built byte by
//! byte in Move field order), and the reader over a fake view source.

mod handoff;
mod reader;
mod view;

use serde_json::{json, Value};

struct Bcs(Vec<u8>);

impl Bcs {
    fn new() -> Self {
        Bcs(Vec::new())
    }
    fn uleb(&mut self, mut n: usize) -> &mut Self {
        loop {
            let byte = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                self.0.push(byte);
                return self;
            }
            self.0.push(byte | 0x80);
        }
    }
    fn addr(&mut self, b: u8) -> &mut Self {
        self.0.extend([b; 32]);
        self
    }
    fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend(v.to_le_bytes());
        self
    }
    fn byte(&mut self, b: u8) -> &mut Self {
        self.0.push(b);
        self
    }
    fn string(&mut self, s: &str) -> &mut Self {
        self.uleb(s.len());
        self.0.extend(s.as_bytes());
        self
    }
    /// `Option<pke::EncryptionKey>`: `Some(XWing { pk })`.
    fn xwing_key(&mut self, pk: &[u8]) -> &mut Self {
        self.byte(1).byte(2).uleb(pk.len());
        self.0.extend(pk);
        self
    }
    /// One `secret_usage::Secret`.
    fn secret(&mut self, keypair_id: u8, session: u8, usage: u64, note: &str) -> &mut Self {
        self.addr(keypair_id).addr(session).u64(usage).string(note)
    }
    /// The view-result form: the bytes as a `0x` hex string.
    fn values(&self) -> Vec<Value> {
        vec![json!(format!("0x{}", hex::encode(&self.0)))]
    }
}

/// A proposal slot: `Some(ProposalView)` with an `EpochSpec::V1`.
fn proposal(b: &mut Bcs, passed: bool) {
    b.byte(1).uleb(0).addr(0xA2).uleb(1).addr(0x03).u64(3600);
    b.uleb(1).addr(0x51).uleb(1).u64(16).string("new");
    b.string("desc").u64(8).addr(0x71).uleb(2).byte(1).byte(0).byte(passed as u8);
}

/// A full `StateView` of version 0xA1: two nodes (one with an epoch key), one secret, an empty
/// and a passed proposal slot, a running epoch change towards version 0xA2.
fn state_view(epoch_start: u64, passed: bool, running: bool) -> Bcs {
    let mut b = Bcs::new();
    b.addr(0xA1).addr(0).u64(7).u64(epoch_start).u64(5_000);
    b.uleb(2).addr(0x01).byte(1).string("http://n1").xwing_key(&[9, 9, 9]);
    b.addr(0x02).byte(1).string("http://n2").byte(0);
    b.uleb(1).secret(0x51, 0x52, 16, "note");
    b.addr(0xE1).addr(0xE0);
    b.uleb(2).byte(0);
    proposal(&mut b, passed);
    if running {
        b.byte(1).byte(1).u64(1).addr(0xE2).uleb(1).addr(0x03).addr(0xA2).byte(0);
    } else {
        b.byte(0);
    }
    b
}

/// `Handoff::V1` of epoch 3: nodes 0x01 (with an epoch key) and 0x02, one secret.
fn handoff() -> Bcs {
    let mut b = Bcs::new();
    b.uleb(0).u64(3).u64(1_000).u64(5_000);
    b.uleb(2).addr(0x01).addr(0x02);
    b.uleb(2).byte(1).string("http://n1").byte(1).string("http://n2");
    b.addr(0xE1);
    b.uleb(2).xwing_key(&[7, 7]).byte(0);
    b.addr(0xE0);
    b.uleb(1).secret(0x51, 0x52, 16, "note");
    b
}
