// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The pull client (protocols.md §6.6): **holders pull**. One attempt POSTs a [`PullRequest`]
//! to the endpoint of the node that has the item and returns the response body (at most
//! [`MAX_RESPONSE_BYTES`]); retries with exponential backoff are scheduled by the caller's
//! [`Backoff`], the party that knows what it is missing, so a slow peer never blocks anything.
//! The module knows nothing of chains or stores: the caller names the endpoint and checks what
//! it gets.

use super::types::Addr;
use super::wire::{self, MsgKind, PullRequest, MAX_RESPONSE_BYTES, PULL_PATH};
use crate::wlog;
use anyhow::Result;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Why a pull failed.
#[derive(Debug)]
pub enum FetchError {
    /// The responder will never serve this item (HTTP 410): stop asking.
    Gone(String),
    /// Anything else: retry with backoff.
    Retry(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchError::Gone(m) => write!(f, "gone: {m}"),
            FetchError::Retry(m) => write!(f, "{m}"),
        }
    }
}

/// Read a response body, refusing more than `max` bytes.
pub(super) async fn read_capped(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    if resp.content_length().is_some_and(|l| l > max as u64) {
        return Err(format!("response larger than {max} bytes"));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("read body: {e}"))? {
        if out.len() + chunk.len() > max {
            return Err(format!("response larger than {max} bytes"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| reqwest::Client::builder().timeout(Duration::from_secs(30)).build().expect("reqwest client"))
}

/// One pull attempt of item `(kind, session, position)` from the node serving at `endpoint`.
pub async fn fetch(endpoint: &str, kind: MsgKind, session: &Addr, position: u64) -> Result<Vec<u8>, FetchError> {
    let request = wire::encode(&PullRequest::new(kind, *session, position));
    let url = format!("{}{}", endpoint.trim_end_matches('/'), PULL_PATH);
    let resp = client()
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(request)
        .send()
        .await
        .map_err(|e| FetchError::Retry(format!("POST {url}: {e}")))?;
    let status = resp.status();
    if status == reqwest::StatusCode::OK {
        return read_capped(resp, MAX_RESPONSE_BYTES).await.map_err(|e| FetchError::Retry(format!("POST {url}: {e}")));
    }
    let text: String = read_capped(resp, 1024)
        .await
        .map(|b| String::from_utf8_lossy(&b).chars().take(200).collect())
        .unwrap_or_default();
    let msg = format!("POST {url}: {status}: {text}");
    if status == reqwest::StatusCode::GONE {
        Err(FetchError::Gone(msg))
    } else {
        Err(FetchError::Retry(msg))
    }
}

/// Pull item `(kind, session, position)` from `endpoint` unless it is backing off in `backoff`;
/// check and store it with `accept`. `true` = stored now. A "never" answer stops further pulls of
/// the item.
pub async fn pull<F, Fut>(backoff: &Backoff, endpoint: &str, kind: MsgKind, session: &Addr, position: u64, accept: F) -> bool
where
    F: FnOnce(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    if !backoff.due(kind, session, position) {
        return false;
    }
    let policy = RetryPolicy::default();
    let r = match fetch(endpoint, kind, session, position).await {
        Ok(body) => accept(body).await.map_err(|e| FetchError::Retry(format!("{e:#}"))),
        Err(e) => Err(e),
    };
    let s = hex::encode(&session[..4]);
    match r {
        Ok(()) => {
            backoff.record(kind, session, position, true, &policy);
            true
        }
        Err(FetchError::Gone(m)) => {
            backoff.give_up(kind, session, position);
            wlog!("pq: [pull {s}] {kind:?} {position}: {m} (not asking again)");
            false
        }
        Err(FetchError::Retry(_)) => {
            backoff.record(kind, session, position, false, &policy);
            false
        }
    }
}

// ── Retry scheduling (client) ────────────────────────────────────────────────

/// Exponential backoff schedule for pulls of one item.
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    pub initial: Duration,
    pub max: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy { initial: Duration::from_secs(1), max: Duration::from_secs(30) }
    }
}

/// Per-item pull bookkeeping (in memory; after a restart everything still missing is simply
/// pulled again, and responders answer idempotently).
///
/// An item is identified by `(kind, session, slot)`: for a dealing, the VSS session and this
/// node's global position in it (an address can hold two positions in a dual session); for a
/// masked opening, the DKR session and the old holder's index.
#[derive(Default)]
pub struct Backoff {
    entries: Mutex<HashMap<(MsgKind, Addr, u64), BackoffEntry>>,
}

#[derive(Clone, Copy)]
struct BackoffEntry {
    /// Fetched, or the responder said it never will serve it.
    finished: bool,
    failures: u32,
    next: Instant,
}

impl Backoff {
    /// Whether `(kind, session, slot)` should be pulled now.
    pub fn due(&self, kind: MsgKind, session: &Addr, slot: u64) -> bool {
        match self.entries.lock().unwrap().get(&(kind, *session, slot)) {
            None => true,
            Some(e) => !e.finished && Instant::now() >= e.next,
        }
    }

    /// Record one attempt; `ok` = fetched and stored.
    pub fn record(&self, kind: MsgKind, session: &Addr, slot: u64, ok: bool, policy: &RetryPolicy) {
        let mut m = self.entries.lock().unwrap();
        let e = m.entry((kind, *session, slot)).or_insert(BackoffEntry {
            finished: false,
            failures: 0,
            next: Instant::now(),
        });
        if ok {
            e.finished = true;
        } else {
            e.failures = e.failures.saturating_add(1);
            let exp = policy.initial.saturating_mul(1u32 << e.failures.min(16).saturating_sub(1));
            e.next = Instant::now() + exp.min(policy.max);
        }
    }

    /// The responder will never serve this item: stop pulling it.
    pub fn give_up(&self, kind: MsgKind, session: &Addr, slot: u64) {
        let mut m = self.entries.lock().unwrap();
        let e = m.entry((kind, *session, slot)).or_insert(BackoffEntry {
            finished: true,
            failures: 0,
            next: Instant::now(),
        });
        e.finished = true;
    }

    /// Forget a finished session.
    pub fn forget_session(&self, session: &Addr) {
        self.entries.lock().unwrap().retain(|(_, s, _), _| s != session);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_schedule() {
        let b = Backoff::default();
        let p = RetryPolicy { initial: Duration::from_secs(10), max: Duration::from_secs(60) };
        let (s, slot) = ([1u8; 32], 2u64);
        assert!(b.due(MsgKind::Dealing, &s, slot));
        b.record(MsgKind::Dealing, &s, slot, false, &p);
        assert!(!b.due(MsgKind::Dealing, &s, slot)); // backing off
        assert!(b.due(MsgKind::Aggregate, &s, slot)); // independent key
        assert!(b.due(MsgKind::Dealing, &s, slot + 1)); // other slot
        b.record(MsgKind::Dealing, &s, slot, true, &p);
        assert!(!b.due(MsgKind::Dealing, &s, slot)); // done
        b.forget_session(&s);
        assert!(b.due(MsgKind::Dealing, &s, slot));
        b.give_up(MsgKind::Aggregate, &s, 5);
        assert!(!b.due(MsgKind::Aggregate, &s, 5));
        let zero = RetryPolicy { initial: Duration::ZERO, max: Duration::ZERO };
        b.record(MsgKind::Dealing, &s, slot, false, &zero);
        assert!(b.due(MsgKind::Dealing, &s, slot));
    }
}
