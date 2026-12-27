// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Which version of the ACE packages a chain call goes to (protocols.md §2.5).
//!
//! A deployment is a chain of versions behind one core (`ace_core::core`): the version
//! `core::current()` runs the network; earlier ones keep their sessions and views readable but
//! run nothing (`network::touch` / `new_proposal` abort there). Every session (`epoch_change`,
//! `pq_dkg`, `pq_dkr`, `pq_vss`) lives at an address of its own and belongs to the version that
//! created it, and so do the registrations its attempt collected (kept in that `epoch_change`). So:
//!
//! - reads and writes about a session go to the version that created it, found once from the
//!   type of the session resource at its address (`0x<version>::pq_dkg::Session`) and cached;
//! - key lookups and registrations for an epoch change go to the version of its
//!   `epoch_change` session;
//! - other reads (endpoints) go to the current version once it is activated, and before that
//!   to the last activated version the maintainer read ([`Versions::read`]);
//! - a write to a version that is not the current one is skipped and reported as done: nothing
//!   reads that version's sessions any more, and they leave the node's view once the new
//!   version's state is read.

use super::SessionKind;
use crate::pq::types::{parse_addr, Addr};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

/// The module of an ACE session resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionModule {
    EpochChange,
    PqDkg,
    PqDkr,
    PqVss,
    PqRecon,
}

impl SessionModule {
    fn from_module_name(name: &str) -> Option<Self> {
        match name {
            "epoch_change" => Some(SessionModule::EpochChange),
            "pq_dkg" => Some(SessionModule::PqDkg),
            "pq_dkr" => Some(SessionModule::PqDkr),
            "pq_vss" => Some(SessionModule::PqVss),
            "pq_recon" => Some(SessionModule::PqRecon),
            _ => None,
        }
    }

    pub fn kind(self) -> SessionKind {
        match self {
            SessionModule::PqDkg => SessionKind::PqDkg,
            SessionModule::PqDkr => SessionKind::PqDkr,
            SessionModule::PqVss => SessionKind::PqVss,
            SessionModule::EpochChange | SessionModule::PqRecon => SessionKind::Other,
        }
    }
}

/// The version and module of the ACE session among `types`, the resource types at one address
/// as the REST API prints them (`0x…::pq_dkg::Session`).
pub fn classify(types: &[String]) -> Option<(Addr, SessionModule)> {
    types.iter().find_map(|t| {
        let mut parts = t.split("::");
        let (addr, module, name) = (parts.next()?, parts.next()?, parts.next()?);
        if name != "Session" || parts.next().is_some() {
            return None;
        }
        Some((parse_addr(addr).ok()?, SessionModule::from_module_name(module)?))
    })
}

/// Whether a failed `network::activate` aborted with `ace::network::E_ALREADY_ACTIVE`
/// (`0x80010`): another node activated the version first.
pub fn is_already_active_abort(err: &str) -> bool {
    err.contains("E_ALREADY_ACTIVE") || (err.contains("::network") && err.contains("0x80010"))
}

#[derive(Default)]
struct Routing {
    current: Option<Addr>,
    read: Option<Addr>,
    sessions: HashMap<Addr, (Addr, SessionModule)>,
    skipped: HashSet<Addr>,
}

/// The versions one node knows of (module docs).
#[derive(Default)]
pub struct Versions {
    r: Mutex<Routing>,
}

impl Versions {
    /// Once per maintainer iteration: `current` is `core::current()`; `read` the version other
    /// reads go to (`current` once it is activated, before that the last activated version read).
    pub fn set(&self, current: Addr, read: Option<Addr>) {
        let mut r = self.r.lock().unwrap();
        r.current = Some(current);
        r.read = read;
    }

    /// The version other reads go to: `read`, else the current one.
    pub fn read(&self) -> Option<Addr> {
        let r = self.r.lock().unwrap();
        r.read.or(r.current)
    }

    /// The current version alone (a process that is not the maintainer reads it from the core).
    pub fn set_current(&self, current: Addr) {
        self.r.lock().unwrap().current = Some(current);
    }

    /// Whether a write to `version` can take effect: it is the current version (or none is
    /// known yet, and the chain decides).
    pub fn writable(&self, version: &Addr) -> bool {
        self.r.lock().unwrap().current.is_none_or(|c| c == *version)
    }

    /// Record that writes to `version` are being skipped; true the first time (log once).
    pub fn note_skipped(&self, version: &Addr) -> bool {
        self.r.lock().unwrap().skipped.insert(*version)
    }

    /// The version and module of the session at `addr`, if known.
    pub fn session(&self, addr: &Addr) -> Option<(Addr, SessionModule)> {
        self.r.lock().unwrap().sessions.get(addr).copied()
    }

    /// Remember the version and module of the session at `addr` (they never change).
    pub fn remember(&self, addr: Addr, version: Addr, module: SessionModule) {
        self.r.lock().unwrap().sessions.insert(addr, (version, module));
    }
}
