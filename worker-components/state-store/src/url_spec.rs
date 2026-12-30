// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `--state-store <url>` parsing.

use anyhow::{anyhow, bail, Context, Result};
use std::path::PathBuf;
use url::Url;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Backend {
    File,
    Sqlite,
    Redis,
    Postgres,
    S3,
}

impl Backend {
    pub fn name(&self) -> &'static str {
        match self {
            Backend::File => "file",
            Backend::Sqlite => "sqlite",
            Backend::Redis => "redis",
            Backend::Postgres => "postgres",
            Backend::S3 => "s3",
        }
    }
}

/// A parsed, validated state-store URL.
#[derive(Clone)]
pub struct StoreUrl {
    pub backend: Backend,
    raw: String,
    url: Url,
}

impl std::fmt::Debug for StoreUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreUrl")
            .field("backend", &self.backend)
            .field("url", &self.redacted())
            .finish()
    }
}

impl StoreUrl {
    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        let url = Url::parse(raw).with_context(|| "invalid --state-store URL".to_string())?;
        let backend = match url.scheme() {
            "file" => Backend::File,
            "sqlite" => Backend::Sqlite,
            "redis" | "rediss" => Backend::Redis,
            "postgres" | "postgresql" => Backend::Postgres,
            "s3" => Backend::S3,
            other => bail!(
                "unsupported --state-store scheme '{other}://' \
                 (expected file, sqlite, redis, rediss, postgres, postgresql, or s3)"
            ),
        };
        let spec = StoreUrl { backend, raw: raw.to_string(), url };
        // Validate backend-specific shape eagerly so config errors surface at startup.
        match backend {
            Backend::File => {
                spec.file_path()?;
            }
            Backend::Sqlite => {
                spec.sqlite_path()?;
            }
            Backend::S3 => {
                spec.s3_bucket()?;
            }
            Backend::Redis | Backend::Postgres => {
                if spec.url.host_str().unwrap_or("").is_empty() {
                    bail!("{}:// state-store URL needs a host", backend.name());
                }
            }
        }
        Ok(spec)
    }

    /// The URL exactly as given (may contain credentials; never log this).
    pub fn raw(&self) -> &str {
        &self.raw
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    /// URL safe to log: password replaced by `***`, query string dropped.
    pub fn redacted(&self) -> String {
        let mut u = self.url.clone();
        if u.password().is_some() {
            let _ = u.set_password(Some("***"));
        }
        if u.query().is_some() {
            u.set_query(Some("…"));
        }
        u.to_string()
    }

    /// `file:///var/lib/ace` → `/var/lib/ace`. Host must be empty or `localhost`.
    pub fn file_path(&self) -> Result<PathBuf> {
        match self.url.host_str() {
            None | Some("") | Some("localhost") => {}
            Some(h) => bail!(
                "file:// state-store URL must be absolute (file:///path); got host '{h}'"
            ),
        }
        let p = self
            .url
            .to_file_path()
            .map_err(|_| anyhow!("file:// state-store URL is not a valid local path"))?;
        if p.as_os_str().is_empty() || p == std::path::Path::new("/") {
            bail!("file:// state-store URL must name a directory other than /");
        }
        Ok(p)
    }

    /// `sqlite:///data/ace.db` → `/data/ace.db`; `sqlite://ace.db` → `ace.db` (relative).
    pub fn sqlite_path(&self) -> Result<PathBuf> {
        let rest = self
            .raw
            .strip_prefix("sqlite://")
            .ok_or_else(|| anyhow!("sqlite state-store URL must start with sqlite://"))?;
        let rest = rest.split(['?', '#']).next().unwrap_or("");
        if rest.is_empty() {
            bail!("sqlite:// state-store URL needs a file path, e.g. sqlite:///data/ace.db");
        }
        Ok(PathBuf::from(rest))
    }

    /// `s3://bucket/prefix?...` → `"bucket"`.
    pub fn s3_bucket(&self) -> Result<String> {
        match self.url.host_str() {
            Some(b) if !b.is_empty() => Ok(b.to_string()),
            _ => bail!("s3:// state-store URL needs a bucket: s3://BUCKET[/PREFIX][?endpoint=…]"),
        }
    }

    /// Path component after the bucket, without leading/trailing `/`.
    pub fn s3_prefix(&self) -> String {
        self.url.path().trim_matches('/').to_string()
    }

    /// Query parameter lookup.
    pub fn query(&self, name: &str) -> Option<String> {
        self.url
            .query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spec_examples() {
        let f = StoreUrl::parse("file:///var/lib/ace").unwrap();
        assert_eq!(f.backend, Backend::File);
        assert_eq!(f.file_path().unwrap(), PathBuf::from("/var/lib/ace"));

        let s = StoreUrl::parse("sqlite:///data/ace.db").unwrap();
        assert_eq!(s.backend, Backend::Sqlite);
        assert_eq!(s.sqlite_path().unwrap(), PathBuf::from("/data/ace.db"));
        let s = StoreUrl::parse("sqlite://ace.db").unwrap();
        assert_eq!(s.sqlite_path().unwrap(), PathBuf::from("ace.db"));

        assert_eq!(StoreUrl::parse("redis://host:6379/0").unwrap().backend, Backend::Redis);
        assert_eq!(StoreUrl::parse("rediss://host:6380/1").unwrap().backend, Backend::Redis);
        assert_eq!(StoreUrl::parse("postgres://user@host/db").unwrap().backend, Backend::Postgres);
        assert_eq!(StoreUrl::parse("postgresql://user@host/db").unwrap().backend, Backend::Postgres);

        let s3 = StoreUrl::parse(
            "s3://my-bucket/ace/node1?endpoint=https://storage.googleapis.com&region=auto",
        )
        .unwrap();
        assert_eq!(s3.backend, Backend::S3);
        assert_eq!(s3.s3_bucket().unwrap(), "my-bucket");
        assert_eq!(s3.s3_prefix(), "ace/node1");
        assert_eq!(s3.query("endpoint").as_deref(), Some("https://storage.googleapis.com"));
        assert_eq!(s3.query("region").as_deref(), Some("auto"));
        assert_eq!(StoreUrl::parse("s3://b").unwrap().s3_prefix(), "");
    }

    #[test]
    fn rejects_bad_urls() {
        for bad in [
            "",
            "/var/lib/ace",
            "ftp://x/y",
            "file://relative/path",
            "file:///",
            "sqlite://",
            "s3:///no-bucket",
            "redis:///0",
            "postgres:///db",
        ] {
            assert!(StoreUrl::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn redacts_credentials() {
        let u = StoreUrl::parse("postgres://ace:hunter2@db.internal:5432/ace?sslmode=require")
            .unwrap();
        let r = u.redacted();
        assert!(!r.contains("hunter2"), "{r}");
        assert!(!r.contains("sslmode"), "{r}");
        assert!(r.contains("ace:***@db.internal"), "{r}");
        assert!(!format!("{u:?}").contains("hunter2"));
    }
}
