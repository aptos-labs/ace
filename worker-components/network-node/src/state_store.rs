// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! The maintainer's persistent state store ([`ace_state_store::PqState`]): post-quantum secret
//! material that cannot be re-read from chain. The maintainer is its only writer.

use crate::wlog;
use anyhow::{anyhow, Result};
use std::sync::Arc;

/// Open the optional persistent state store. `None`/empty URL ⇒ `Ok(None)`.
///
/// Values are encrypted with `k_state = KDF(account_sk, "ace-state-v1")`, so
/// the store must be opened with the same account key that wrote it.
pub async fn open_state_store(
    url: Option<&str>,
    account_sk: &ed25519_dalek::SigningKey,
) -> Result<Option<Arc<ace_state_store::PqState>>> {
    let Some(url) = url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let spec = ace_state_store::StoreUrl::parse(url)?;
    let raw = ace_state_store::open_spec(&spec)
        .await
        .map_err(|e| anyhow!("open state store {}: {:#}", spec.redacted(), e))?;
    let seed = zeroize::Zeroizing::new(account_sk.to_bytes());
    let state = ace_state_store::PqState::open_encrypted(raw, seed.as_ref()).await.map_err(|e| {
        anyhow!(
            "load state store {}: {:#} (if the account key changed, the old store \
             cannot be decrypted; point --state-store at an empty location)",
            spec.redacted(),
            e
        )
    })?;
    let held: Vec<String> = state.epoch_changes().await.iter().map(ace_state_store::epoch_change_hex).collect();
    wlog!(
        "network-node: state store opened (backend={} url={} epoch_changes={:?})",
        spec.backend.name(),
        spec.redacted(),
        held
    );
    Ok(Some(Arc::new(state)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sk(b: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[b; 32])
    }

    #[tokio::test]
    async fn state_store_absent_means_none() {
        assert!(open_state_store(None, &test_sk(1)).await.unwrap().is_none());
        assert!(open_state_store(Some("  "), &test_sk(1)).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn state_store_rejects_bad_url() {
        assert!(open_state_store(Some("ftp://x/y"), &test_sk(1)).await.is_err());
        assert!(open_state_store(Some("/no/scheme"), &test_sk(1)).await.is_err());
    }

    #[tokio::test]
    async fn state_store_file_backend_persists_and_is_bound_to_account_key() {
        let dir = std::env::temp_dir().join(format!("ace-nn-state-{}", uuid::Uuid::new_v4()));
        let url = format!("file://{}", dir.display());
        {
            let st = open_state_store(Some(&url), &test_sk(1)).await.unwrap().unwrap();
            st.put_epoch_seed(&[4u8; 32], &[9u8; 32]).await.unwrap();
        }
        let st = open_state_store(Some(&url), &test_sk(1)).await.unwrap().unwrap();
        assert_eq!(*st.get_epoch_seed(&[4u8; 32]).await.unwrap().unwrap(), [9u8; 32]);
        drop(st);
        // A different account key cannot open (decrypt) the same store.
        let err = open_state_store(Some(&url), &test_sk(2)).await.err().unwrap();
        assert!(format!("{err:#}").contains("account key changed"), "{err:#}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
