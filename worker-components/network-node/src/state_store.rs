// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The maintainer's persistent state store ([`ace_state_store::PqState`]): post-quantum secret
//! material that cannot be re-read from chain. The maintainer is its only writer.

use crate::wlog;
use anyhow::{anyhow, Result};
use std::sync::Arc;

/// Open the optional persistent state store. `None`/empty URL ⇒ `Ok(None)`.
pub async fn open_state_store(url: Option<&str>) -> Result<Option<Arc<ace_state_store::PqState>>> {
    let Some(url) = url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let spec = ace_state_store::StoreUrl::parse(url)?;
    let raw = ace_state_store::open_spec(&spec)
        .await
        .map_err(|e| anyhow!("open state store {}: {:#}", spec.redacted(), e))?;
    let state = ace_state_store::PqState::open(raw)
        .await
        .map_err(|e| anyhow!("load state store {}: {:#}", spec.redacted(), e))?;
    let held: Vec<String> = state.epoch_changes().await?.iter().map(ace_state_store::epoch_change_hex).collect();
    wlog!(
        "network-node: state store opened (backend={} url={} epoch_changes={:?})",
        spec.backend.name(),
        spec.redacted(),
        held
    );
    Ok(Some(Arc::new(state)))
}

static STORE: std::sync::Mutex<Option<(String, Arc<ace_state_store::PqState>)>> = std::sync::Mutex::new(None);
static STORE_OPENING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The process's state store; opened from `url` by the first call, which later calls get back. A
/// later call with another url is an error.
pub async fn init_or_get(url: &str) -> Result<Arc<ace_state_store::PqState>> {
    let _opening = STORE_OPENING.lock().await;
    if let Some((open, store)) = STORE.lock().unwrap().as_ref() {
        anyhow::ensure!(open == url, "this process already uses the state store {open}, not {url}");
        return Ok(store.clone());
    }
    let store = open_state_store(Some(url)).await?.ok_or_else(|| anyhow!("--state-store is required"))?;
    *STORE.lock().unwrap() = Some((url.to_string(), store.clone()));
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn state_store_absent_means_none() {
        assert!(open_state_store(None).await.unwrap().is_none());
        assert!(open_state_store(Some("  ")).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn state_store_rejects_bad_url() {
        assert!(open_state_store(Some("ftp://x/y")).await.is_err());
        assert!(open_state_store(Some("/no/scheme")).await.is_err());
    }

    #[tokio::test]
    async fn state_store_file_backend_persists() {
        let dir = std::env::temp_dir().join(format!("ace-nn-state-{}", uuid::Uuid::new_v4()));
        let url = format!("file://{}", dir.display());
        {
            let st = open_state_store(Some(&url)).await.unwrap().unwrap();
            st.put_epoch_seed(&[4u8; 32], &[9u8; 32]).await.unwrap();
        }
        let st = open_state_store(Some(&url)).await.unwrap().unwrap();
        assert_eq!(*st.get_epoch_seed(&[4u8; 32]).await.unwrap().unwrap(), [9u8; 32]);
        drop(st);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
