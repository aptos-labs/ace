// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! In-process store for tests. Not reachable from a URL: losing it on restart
//! would silently make the node sit out every epoch.

use crate::{validate_key, StateStore};
use anyhow::Result;
use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Default)]
pub struct MemoryStore {
    map: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Raw view of stored keys (tests).
    pub fn keys(&self) -> Vec<String> {
        self.map.lock().unwrap().keys().cloned().collect()
    }

    /// Overwrite a raw value without validation (tests: simulate tampering).
    pub fn put_raw(&self, key: &str, value: Vec<u8>) {
        self.map.lock().unwrap().insert(key.to_string(), value);
    }

    pub fn get_raw(&self, key: &str) -> Option<Vec<u8>> {
        self.map.lock().unwrap().get(key).cloned()
    }
}

#[async_trait::async_trait]
impl StateStore for MemoryStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        validate_key(key)?;
        Ok(self.map.lock().unwrap().get(key).cloned())
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        validate_key(key)?;
        self.map.lock().unwrap().insert(key.to_string(), value.to_vec());
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        validate_key(key)?;
        self.map.lock().unwrap().remove(key);
        Ok(())
    }

    async fn list(&self, dir: &str) -> Result<Vec<String>> {
        validate_key(dir)?;
        let under = format!("{dir}/");
        Ok(self.map.lock().unwrap().keys().filter(|k| k.starts_with(&under)).cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn conformance() {
        crate::conformance::run(&super::MemoryStore::new(), "t").await;
    }
}
