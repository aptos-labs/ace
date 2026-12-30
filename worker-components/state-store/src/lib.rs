// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Persistent state store for the network-node maintainer.
//!
//! Holds the post-quantum secret material that cannot be re-derived from the
//! chain: a seed per epoch change, one share per PQ secret, and what the PQ
//! protocols dealt and received (see `docs/operators/state-store.md`).
//!
//! Layers, bottom to top:
//!
//! * [`StateStore`] — raw `get` / `put` / `delete` / `list` over opaque bytes. No
//!   transactions, no compare-and-swap. Backends are selected by URL scheme
//!   ([`open`]); every backend except `file://` sits behind a cargo feature.
//! * [`PqState`] — typed accessors: epoch seeds and ledger versions per epoch
//!   change, session material by role and session (with its tag), the epoch
//!   index, and erasure.
//!
//! **Many processes, one URL.** The maintainer, the protocol processes and the request
//! handlers open the same URL, possibly from different machines (`redis://`, `postgres://`,
//! `s3://`; `file://` and `sqlite://` only on one host). A store is a set of independent keys:
//! one key is read and written atomically, nothing spans two keys, and there is no
//! compare-and-swap. Whatever a process writes under a key, no other process writes a
//! different value under it, so no coordination is needed.

mod file;
mod memory;
mod typed;
mod url_spec;

#[cfg(feature = "redis")]
mod redis_store;
#[cfg(feature = "s3")]
mod s3;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
mod sql;

use anyhow::{bail, Result};
use std::sync::Arc;

pub use file::FileStore;
pub use memory::MemoryStore;
pub use typed::{epoch_change_hex, EpochIndex, GcReport, PqState, Role};
pub use url_spec::{Backend, StoreUrl};

#[cfg(feature = "redis")]
pub use redis_store::RedisStore;
#[cfg(feature = "s3")]
pub use s3::S3Store;
#[cfg(feature = "postgres")]
pub use sql::PostgresStore;
#[cfg(feature = "sqlite")]
pub use sql::SqliteStore;

/// Raw key/value store. Keys are validated by [`validate_key`]; values are
/// opaque bytes, stored as given.
///
/// Semantics every backend must provide:
/// * `put` overwrites atomically: a concurrent or post-crash `get` returns
///   either the old or the new value, never a mix.
/// * `put` is durable once it returns `Ok`.
/// * `delete` of a missing key is `Ok(())`.
/// * `list` returns every key under a directory, as of the time of the call, so several
///   processes can use one store.
#[async_trait::async_trait]
pub trait StateStore: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    async fn put(&self, key: &str, value: &[u8]) -> Result<()>;
    async fn delete(&self, key: &str) -> Result<()>;
    /// Every key that starts with `dir` followed by `/` (`dir` is a valid key itself: its
    /// segments are the leading segments of the keys returned), ascending.
    async fn list(&self, dir: &str) -> Result<Vec<String>>;
}

/// Maximum key length in bytes. Comfortably below every backend's limit
/// (S3: 1024, file names: 255 per component) and above the longest key the
/// network node writes (about 100 bytes: a VSS share,
/// `v1/dvss-1st-holders/<64 hex digits>/vss/<position>`).
pub const MAX_KEY_LEN: usize = 256;

/// Keys are `/`-separated segments of `[A-Za-z0-9._-]`, no empty segments and
/// no segment starting with `.` (rules out `.`, `..`, and backend temp files), no leading or trailing `/`. This keeps them safe as file paths,
/// object-store paths, SQL text, and Redis keys.
pub fn validate_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > MAX_KEY_LEN {
        bail!("state-store key length must be 1..={MAX_KEY_LEN}, got {}", key.len());
    }
    for seg in key.split('/') {
        if seg.is_empty() || seg.starts_with('.') {
            bail!("state-store key {key:?} has an empty segment or one starting with '.'");
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        {
            bail!("state-store key {key:?} contains characters outside [A-Za-z0-9._-/]");
        }
    }
    Ok(())
}

/// Open the backend named by `url`. Fails with a clear message when the
/// scheme's cargo feature was not compiled in.
pub async fn open(url: &str) -> Result<Arc<dyn StateStore>> {
    let spec = StoreUrl::parse(url)?;
    open_spec(&spec).await
}

pub async fn open_spec(spec: &StoreUrl) -> Result<Arc<dyn StateStore>> {
    match spec.backend {
        Backend::File => Ok(Arc::new(FileStore::open(spec).await?)),
        Backend::Sqlite => {
            #[cfg(feature = "sqlite")]
            {
                Ok(Arc::new(SqliteStore::open(spec).await?))
            }
            #[cfg(not(feature = "sqlite"))]
            {
                not_compiled("sqlite")
            }
        }
        Backend::Postgres => {
            #[cfg(feature = "postgres")]
            {
                Ok(Arc::new(PostgresStore::open(spec).await?))
            }
            #[cfg(not(feature = "postgres"))]
            {
                not_compiled("postgres")
            }
        }
        Backend::Redis => {
            #[cfg(feature = "redis")]
            {
                Ok(Arc::new(RedisStore::open(spec).await?))
            }
            #[cfg(not(feature = "redis"))]
            {
                not_compiled("redis")
            }
        }
        Backend::S3 => {
            #[cfg(feature = "s3")]
            {
                Ok(Arc::new(S3Store::open(spec)?))
            }
            #[cfg(not(feature = "s3"))]
            {
                not_compiled("s3")
            }
        }
    }
}

#[allow(dead_code)]
fn not_compiled(name: &str) -> Result<Arc<dyn StateStore>> {
    bail!(
        "state-store backend '{name}' is not compiled into this binary; \
         rebuild with the `{name}` feature of ace-state-store \
         (network-node: `--features state-store-{name}`)"
    )
}

/// Backend-agnostic conformance checks shared by unit and integration tests.
#[doc(hidden)]
pub mod conformance {
    use super::StateStore;

    /// Two handles on one URL (two processes, in effect) see each other at once, and
    /// concurrent overwrites of one key leave exactly one of the written values.
    pub async fn shared(a: &dyn StateStore, b: &dyn StateStore, prefix: &str) {
        let k = format!("{prefix}/shared");
        a.put(&k, b"from a").await.unwrap();
        assert_eq!(b.get(&k).await.unwrap().as_deref(), Some(&b"from a"[..]));
        assert_eq!(b.list(prefix).await.unwrap(), vec![k.clone()]);
        b.delete(&k).await.unwrap();
        assert_eq!(a.get(&k).await.unwrap(), None);

        let (va, vb) = (vec![0xaa; 200_000], vec![0xbb; 200_000]);
        let writes = async {
            for _ in 0..20 {
                tokio::join!(
                    async { a.put(&k, &va).await.unwrap() },
                    async { b.put(&k, &vb).await.unwrap() },
                    async {
                        let seen = a.get(&k).await.unwrap();
                        assert!(seen.is_none() || seen.as_deref() == Some(&va[..]) || seen.as_deref() == Some(&vb[..]));
                    }
                );
            }
        };
        writes.await;
        let last = a.get(&k).await.unwrap().unwrap();
        assert!(last == va || last == vb);
        a.delete(&k).await.unwrap();
    }

    pub async fn run(store: &dyn StateStore, prefix: &str) {
        let k1 = format!("{prefix}/a");
        let k2 = format!("{prefix}/nested/b");

        // Clean slate (integration backends may be reused across runs).
        store.delete(&k1).await.unwrap();
        store.delete(&k2).await.unwrap();

        assert_eq!(store.get(&k1).await.unwrap(), None, "missing key");
        store.delete(&k1).await.unwrap(); // delete of missing key is Ok

        store.put(&k1, b"one").await.unwrap();
        assert_eq!(store.get(&k1).await.unwrap().as_deref(), Some(&b"one"[..]));

        store.put(&k1, b"two").await.unwrap(); // overwrite
        assert_eq!(store.get(&k1).await.unwrap().as_deref(), Some(&b"two"[..]));

        store.put(&k1, b"").await.unwrap(); // empty value is distinct from missing
        assert_eq!(store.get(&k1).await.unwrap().as_deref(), Some(&b""[..]));

        // ≈ 550 KB share-sized value round-trips intact.
        let big: Vec<u8> = (0..551_235u32).map(|i| (i.wrapping_mul(31) >> 3) as u8).collect();
        store.put(&k2, &big).await.unwrap();
        assert_eq!(store.get(&k2).await.unwrap().as_deref(), Some(&big[..]));

        store.delete(&k1).await.unwrap();
        assert_eq!(store.get(&k1).await.unwrap(), None);
        assert_eq!(store.get(&k2).await.unwrap().as_deref(), Some(&big[..]));
        store.delete(&k2).await.unwrap();
        assert_eq!(store.get(&k2).await.unwrap(), None);

        // Listing is by directory, ascending, and sees puts and deletes at once.
        let k3 = format!("{prefix}x/c");
        store.put(&k1, b"1").await.unwrap();
        store.put(&k2, b"2").await.unwrap();
        store.put(&k3, b"3").await.unwrap();
        assert_eq!(store.list(prefix).await.unwrap(), vec![k1.clone(), k2.clone()]);
        store.delete(&k1).await.unwrap();
        assert_eq!(store.list(prefix).await.unwrap(), vec![k2.clone()]);
        store.delete(&k2).await.unwrap();
        store.delete(&k3).await.unwrap();
        assert!(store.list(prefix).await.unwrap().is_empty());
        assert!(store.list("no/such/dir").await.unwrap().is_empty());

        // Invalid keys are rejected before reaching the backend.
        assert!(store.put("../escape", b"x").await.is_err());
        assert!(store.put("/abs", b"x").await.is_err());
        assert!(store.get("a//b").await.is_err());
        assert!(store.delete("sp ace").await.is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_validation() {
        for ok in ["a", "v1/ec/0a1b/seed", "v1/ec/0a1b/share/0xabc", "a.b_c-d"] {
            validate_key(ok).unwrap();
        }
        for bad in ["", "/a", "a/", "a//b", "a/../b", ".", "..", "a b", "a\\b", "é", "a:b", "a/.hidden"] {
            assert!(validate_key(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(validate_key(&"a".repeat(MAX_KEY_LEN + 1)).is_err());
    }

    #[tokio::test]
    async fn uncompiled_backend_errors_clearly() {
        #[cfg(not(feature = "redis"))]
        {
            let err = open("redis://127.0.0.1:6379/0").await.err().unwrap().to_string();
            assert!(err.contains("not compiled"), "{err}");
        }
    }
}
