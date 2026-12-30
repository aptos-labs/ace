// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `s3://BUCKET[/PREFIX][?endpoint=URL&region=R&virtual_hosted=true]` backend
//! (via `object_store`). Works with AWS S3, MinIO, and GCS's S3
//! interoperability (XML API + HMAC keys).
//!
//! Credentials are **not** taken from the URL. They come from the standard
//! AWS environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
//! `AWS_SESSION_TOKEN`), web-identity / IRSA, ECS task roles, or EC2 instance
//! metadata — whatever `object_store`'s `AmazonS3Builder::from_env` resolves.

use crate::{validate_key, StateStore, StoreUrl};
use anyhow::{bail, Context, Result};
use object_store::aws::{AmazonS3, AmazonS3Builder};
use object_store::path::Path;
use futures::TryStreamExt;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};

pub struct S3Store {
    inner: AmazonS3,
    prefix: String,
}

fn parse_bool(name: &str, v: &str) -> Result<bool> {
    match v {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => bail!("s3 state-store URL: {name} must be true/false, got {v:?}"),
    }
}

impl S3Store {
    pub fn open(spec: &StoreUrl) -> Result<Self> {
        let bucket = spec.s3_bucket()?;
        let prefix = spec.s3_prefix();
        if !prefix.is_empty() {
            validate_key(&prefix).context("s3 state-store URL prefix")?;
        }
        for (k, _) in spec.url().query_pairs() {
            if !matches!(k.as_ref(), "endpoint" | "region" | "virtual_hosted") {
                bail!("s3 state-store URL: unknown query parameter {k:?} (expected endpoint, region, virtual_hosted)");
            }
        }
        let mut b = AmazonS3Builder::from_env().with_bucket_name(&bucket);
        if let Some(region) = spec.query("region") {
            b = b.with_region(region);
        }
        if let Some(endpoint) = spec.query("endpoint") {
            if endpoint.starts_with("http://") {
                b = b.with_allow_http(true);
            }
            b = b.with_endpoint(endpoint);
        }
        let virtual_hosted = match spec.query("virtual_hosted") {
            Some(v) => parse_bool("virtual_hosted", &v)?,
            None => false,
        };
        b = b.with_virtual_hosted_style_request(virtual_hosted);
        let inner = b
            .build()
            .with_context(|| format!("configure s3 state store {}", spec.redacted()))?;
        Ok(S3Store { inner, prefix })
    }

    fn path(&self, key: &str) -> Result<Path> {
        validate_key(key)?;
        Ok(if self.prefix.is_empty() {
            Path::from(key)
        } else {
            Path::from(format!("{}/{}", self.prefix, key))
        })
    }
}

#[async_trait::async_trait]
impl StateStore for S3Store {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let p = self.path(key)?;
        match self.inner.get(&p).await {
            Ok(r) => Ok(Some(r.bytes().await.context("s3 GET body")?.to_vec())),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(e).context("s3 GET"),
        }
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        let p = self.path(key)?;
        self.inner
            .put(&p, PutPayload::from(value.to_vec()))
            .await
            .context("s3 PUT")?;
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let p = self.path(key)?;
        match self.inner.delete(&p).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e).context("s3 DELETE"),
        }
    }

    async fn list(&self, dir: &str) -> Result<Vec<String>> {
        let p = self.path(dir)?;
        let strip = if self.prefix.is_empty() { String::new() } else { format!("{}/", self.prefix) };
        let metas: Vec<_> = self.inner.list(Some(&p)).try_collect().await.context("s3 LIST")?;
        let mut out: Vec<String> =
            metas.into_iter().filter_map(|m| m.location.as_ref().strip_prefix(&strip).map(str::to_string)).collect();
        out.sort();
        Ok(out)
    }
}
