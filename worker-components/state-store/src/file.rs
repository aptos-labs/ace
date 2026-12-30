// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `file:///dir` backend: one file per key under `dir`, `/` in keys maps to
//! subdirectories. Writes go to a temp file that is fsynced and atomically
//! renamed over the target; the parent directory is fsynced afterwards.

use crate::{validate_key, StateStore, StoreUrl};
use anyhow::{Context, Result};
use rand::RngCore;
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct FileStore {
    root: PathBuf,
}

/// Temp-file name prefix. Valid key segments never start with `.`, so a temp
/// file can never collide with a real key.
const TMP_PREFIX: &str = ".tmp-";

impl FileStore {
    pub async fn open(spec: &StoreUrl) -> Result<Self> {
        Self::open_dir(spec.file_path()?).await
    }

    pub async fn open_dir(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let r = root.clone();
        tokio::task::spawn_blocking(move || create_private_dir_all(&r))
            .await?
            .with_context(|| format!("create state-store dir {}", root.display()))?;
        Ok(FileStore { root })
    }

    fn path_for(&self, key: &str) -> Result<PathBuf> {
        validate_key(key)?;
        let mut p = self.root.clone();
        for seg in key.split('/') {
            p.push(seg);
        }
        Ok(p)
    }
}

#[cfg(unix)]
fn create_private_dir_all(p: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p)
}

#[cfg(not(unix))]
fn create_private_dir_all(p: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(p)
}

fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn write_atomic(path: &Path, value: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().expect("key path always has a parent");
    create_private_dir_all(dir)?;
    let mut suffix = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut suffix);
    let file_name = path.file_name().unwrap().to_string_lossy();
    let tmp = dir.join(format!("{TMP_PREFIX}{file_name}-{:016x}", u64::from_le_bytes(suffix)));
    let result = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(value)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        fsync_dir(dir)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[async_trait::async_trait]
impl StateStore for FileStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let p = self.path_for(key)?;
        match tokio::fs::read(&p).await {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("read {}", p.display())),
        }
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        let p = self.path_for(key)?;
        let v = value.to_vec();
        let p2 = p.clone();
        tokio::task::spawn_blocking(move || write_atomic(&p2, &v))
            .await?
            .with_context(|| format!("write {}", p.display()))
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let p = self.path_for(key)?;
        let p2 = p.clone();
        tokio::task::spawn_blocking(move || match std::fs::remove_file(&p2) {
            Ok(()) => fsync_dir(p2.parent().unwrap()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        })
        .await?
        .with_context(|| format!("delete {}", p.display()))
    }

    async fn list(&self, dir: &str) -> Result<Vec<String>> {
        let root = self.path_for(dir)?;
        let dir = dir.to_string();
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            walk(&root, &dir, &mut out)?;
            out.sort();
            Ok(out)
        })
        .await?
    }
}

/// Collect the keys of the files under `path` (the directory of key prefix `prefix`), skipping
/// temp files. A missing directory is empty.
fn walk(path: &Path, prefix: &str, out: &mut Vec<String>) -> Result<()> {
    let entries = match std::fs::read_dir(path) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("list {}", path.display())),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let key = format!("{prefix}/{name}");
        if entry.file_type()?.is_dir() {
            walk(&entry.path(), &key, out)?;
        } else {
            out.push(key);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn conformance() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::open_dir(dir.path().join("state")).await.unwrap();
        crate::conformance::run(&store, "t").await;
    }

    #[tokio::test]
    async fn two_handles_share_one_directory() {
        let dir = tempfile::tempdir().unwrap();
        let a = FileStore::open_dir(dir.path().join("state")).await.unwrap();
        let b = FileStore::open_dir(dir.path().join("state")).await.unwrap();
        crate::conformance::shared(&a, &b, "t").await;
    }

    #[tokio::test]
    async fn open_via_url_and_persist_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let url = url::Url::from_directory_path(dir.path().join("s")).unwrap().to_string();
        let store = crate::open(&url).await.unwrap();
        store.put("k/v", b"persisted").await.unwrap();
        drop(store);
        let store = crate::open(&url).await.unwrap();
        assert_eq!(store.get("k/v").await.unwrap().as_deref(), Some(&b"persisted"[..]));
        // No temp files left behind.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path().join("s/k"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftovers, vec!["v".to_string()]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("state");
        let store = FileStore::open_dir(&root).await.unwrap();
        store.put("a/b", b"x").await.unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&root), 0o700);
        assert_eq!(mode(&root.join("a")), 0o700);
        assert_eq!(mode(&root.join("a/b")), 0o600);
    }
}
