// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `redis://` / `rediss://` backend. Keys are stored as `ace-state/<key>` in
//! the database selected by the URL path. Durability depends on the server's
//! persistence settings (AOF strongly recommended; see operator docs).

use crate::{validate_key, StateStore, StoreUrl};
use anyhow::{Context, Result};
use redis::aio::ConnectionManager;
use redis::AsyncCommands;

const PREFIX: &str = "ace-state/";

pub struct RedisStore {
    conn: ConnectionManager,
}

impl RedisStore {
    pub async fn open(spec: &StoreUrl) -> Result<Self> {
        let client = redis::Client::open(spec.raw())
            .with_context(|| format!("parse redis state-store URL {}", spec.redacted()))?;
        let conn = ConnectionManager::new(client)
            .await
            .with_context(|| format!("connect redis state store {}", spec.redacted()))?;
        Ok(RedisStore { conn })
    }

    fn k(key: &str) -> Result<String> {
        validate_key(key)?;
        Ok(format!("{PREFIX}{key}"))
    }
}

#[async_trait::async_trait]
impl StateStore for RedisStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let k = Self::k(key)?;
        let mut c = self.conn.clone();
        let v: Option<Vec<u8>> = c.get(&k).await.context("redis GET")?;
        Ok(v)
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        let k = Self::k(key)?;
        let mut c = self.conn.clone();
        let _: () = c.set(&k, value).await.context("redis SET")?;
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let k = Self::k(key)?;
        let mut c = self.conn.clone();
        let _: i64 = c.del(&k).await.context("redis DEL")?;
        Ok(())
    }
}
