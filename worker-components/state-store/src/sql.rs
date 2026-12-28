// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `sqlite://` and `postgres://` backends (via `sqlx`). Both use a single
//! table `ace_state (k TEXT PRIMARY KEY, v <blob>)` and an upsert for `put`.

#[allow(unused_imports)]
use crate::{validate_key, StateStore, StoreUrl};
#[allow(unused_imports)]
use anyhow::{Context, Result};

#[cfg(feature = "sqlite")]
pub use sqlite_impl::SqliteStore;

#[cfg(feature = "sqlite")]
mod sqlite_impl {
    use super::*;
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
    use sqlx::{Row, SqlitePool};

    pub struct SqliteStore {
        pool: SqlitePool,
    }

    impl SqliteStore {
        pub async fn open(spec: &StoreUrl) -> Result<Self> {
            Self::open_path(spec.sqlite_path()?).await
        }

        pub async fn open_path(path: impl AsRef<std::path::Path>) -> Result<Self> {
            let path = path.as_ref();
            let opts = SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal)
                // Several processes on one host share the file (WAL lets readers run beside the
                // one writer); a writer that finds it locked waits instead of failing.
                .busy_timeout(std::time::Duration::from_secs(30))
                // FULL: a committed `put` survives power loss.
                .synchronous(SqliteSynchronous::Full);
            // One connection per process, so pool members never contend with each other.
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(opts)
                .await
                .with_context(|| format!("open sqlite state store {}", path.display()))?;
            sqlx::query("CREATE TABLE IF NOT EXISTS ace_state (k TEXT PRIMARY KEY NOT NULL, v BLOB NOT NULL)")
                .execute(&pool)
                .await
                .context("create sqlite ace_state table")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
            Ok(SqliteStore { pool })
        }
    }

    #[async_trait::async_trait]
    impl StateStore for SqliteStore {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
            validate_key(key)?;
            let row = sqlx::query("SELECT v FROM ace_state WHERE k = ?1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await
                .context("sqlite get")?;
            Ok(row.map(|r| r.get::<Vec<u8>, _>(0)))
        }

        async fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            validate_key(key)?;
            sqlx::query(
                "INSERT INTO ace_state (k, v) VALUES (?1, ?2) \
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            )
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await
            .context("sqlite put")?;
            Ok(())
        }

        async fn delete(&self, key: &str) -> Result<()> {
            validate_key(key)?;
            sqlx::query("DELETE FROM ace_state WHERE k = ?1")
                .bind(key)
                .execute(&self.pool)
                .await
                .context("sqlite delete")?;
            Ok(())
        }

        async fn list(&self, dir: &str) -> Result<Vec<String>> {
            validate_key(dir)?;
            let under = format!("{dir}/");
            let rows = sqlx::query("SELECT k FROM ace_state WHERE substr(k, 1, ?1) = ?2 ORDER BY k")
                .bind(under.chars().count() as i64)
                .bind(&under)
                .fetch_all(&self.pool)
                .await
                .context("sqlite list")?;
            Ok(rows.into_iter().map(|r| r.get::<String, _>(0)).collect())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[tokio::test]
        async fn conformance() {
            let dir = tempfile::tempdir().unwrap();
            let store = SqliteStore::open_path(dir.path().join("ace.db")).await.unwrap();
            crate::conformance::run(&store, "t").await;
        }

        #[tokio::test]
        async fn two_handles_share_one_file() {
            let dir = tempfile::tempdir().unwrap();
            let a = SqliteStore::open_path(dir.path().join("ace.db")).await.unwrap();
            let b = SqliteStore::open_path(dir.path().join("ace.db")).await.unwrap();
            crate::conformance::shared(&a, &b, "t").await;
        }

        #[tokio::test]
        async fn open_via_url_and_persist_across_reopen() {
            let dir = tempfile::tempdir().unwrap();
            let url = format!("sqlite://{}", dir.path().join("sub-ace.db").display());
            let store = crate::open(&url).await.unwrap();
            store.put("k", b"persisted").await.unwrap();
            drop(store);
            let store = crate::open(&url).await.unwrap();
            assert_eq!(store.get("k").await.unwrap().as_deref(), Some(&b"persisted"[..]));
        }

        #[tokio::test]
        async fn typed_layer_over_sqlite() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ace.db");
            let raw: std::sync::Arc<dyn StateStore> =
                std::sync::Arc::new(SqliteStore::open_path(&path).await.unwrap());
            let st = crate::PqState::open(raw).await.unwrap();
            st.put_epoch_seed(&[10u8; 32], &[2u8; 32]).await.unwrap();
            st.put_item(crate::Role::Shares, &[3u8; 32], Some("t"), "my-result", &vec![5u8; 500_000]).await.unwrap();
            drop(st);
            let raw: std::sync::Arc<dyn StateStore> =
                std::sync::Arc::new(SqliteStore::open_path(&path).await.unwrap());
            let st = crate::PqState::open(raw).await.unwrap();
            assert_eq!(*st.get_epoch_seed(&[10u8; 32]).await.unwrap().unwrap(), [2u8; 32]);
            assert_eq!(st.get_item(crate::Role::Shares, &[3u8; 32], "my-result").await.unwrap().unwrap().len(), 500_000);
            assert_eq!(st.gc_where(|_| false).await.unwrap().seeds_deleted, vec![[10u8; 32]]);
            assert!(st.epoch_changes().await.unwrap().is_empty());
        }
    }
}

#[cfg(feature = "postgres")]
pub use postgres_impl::PostgresStore;

#[cfg(feature = "postgres")]
mod postgres_impl {
    use super::*;
    use sqlx::postgres::{PgPool, PgPoolOptions};
    use sqlx::Row;

    pub struct PostgresStore {
        pool: PgPool,
    }

    impl PostgresStore {
        pub async fn open(spec: &StoreUrl) -> Result<Self> {
            let pool = PgPoolOptions::new()
                .max_connections(2)
                .connect(spec.raw())
                .await
                .with_context(|| format!("connect postgres state store {}", spec.redacted()))?;
            sqlx::query("CREATE TABLE IF NOT EXISTS ace_state (k TEXT PRIMARY KEY NOT NULL, v BYTEA NOT NULL)")
                .execute(&pool)
                .await
                .context("create postgres ace_state table")?;
            Ok(PostgresStore { pool })
        }
    }

    #[async_trait::async_trait]
    impl StateStore for PostgresStore {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
            validate_key(key)?;
            let row = sqlx::query("SELECT v FROM ace_state WHERE k = $1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await
                .context("postgres get")?;
            Ok(row.map(|r| r.get::<Vec<u8>, _>(0)))
        }

        async fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            validate_key(key)?;
            sqlx::query(
                "INSERT INTO ace_state (k, v) VALUES ($1, $2) \
                 ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v",
            )
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await
            .context("postgres put")?;
            Ok(())
        }

        async fn delete(&self, key: &str) -> Result<()> {
            validate_key(key)?;
            sqlx::query("DELETE FROM ace_state WHERE k = $1")
                .bind(key)
                .execute(&self.pool)
                .await
                .context("postgres delete")?;
            Ok(())
        }

        async fn list(&self, dir: &str) -> Result<Vec<String>> {
            validate_key(dir)?;
            let under = format!("{dir}/");
            let rows = sqlx::query("SELECT k FROM ace_state WHERE left(k, $1) = $2 ORDER BY k COLLATE \"C\"")
                .bind(under.chars().count() as i32)
                .bind(&under)
                .fetch_all(&self.pool)
                .await
                .context("postgres list")?;
            Ok(rows.into_iter().map(|r| r.get::<String, _>(0)).collect())
        }
    }
}
