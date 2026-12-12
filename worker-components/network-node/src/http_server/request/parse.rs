// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use std::time::Instant;

use vss_common::pke::{pke_decrypt_bytes, Ciphertext, SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305};
use vss_common::pke_xwing;

use super::super::outcome::{Outcome, Reason, RequestContext};
use super::super::state::AppState;
use crate::secrets::Snapshot;
use crate::verify::{pq_prf_request_ad, PqPrfRequest, WorkerRequest};

pub(crate) fn decrypt_and_parse_request(
    state: &AppState,
    ct_bytes: &[u8],
    ctx: &mut RequestContext,
) -> Result<WorkerRequest, Outcome> {
    let decrypt_start = Instant::now();
    let req_bytes = pke_decrypt_bytes(state.pke_dk_bytes.as_ref(), ct_bytes)
        .map_err(|e| bad_request(format!("pke decrypt failed: {:#}", e)))?;
    ctx.decrypt_ms = Some(decrypt_start.elapsed().as_millis() as u64);
    bcs::from_bytes(&req_bytes)
        .map_err(|e| bad_request(format!("bcs decode WorkerRequest failed: {}", e)))
}

/// Whether the request body is a PQ envelope: an X-Wing (scheme 2) `pke::Ciphertext`. A v1
/// envelope is never scheme 2 (the long-term `PkeEncryptionKey` refuses it, wire-formats §1.4).
pub(crate) fn is_pq_envelope(ct_bytes: &[u8]) -> bool {
    ct_bytes.first() == Some(&SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305)
}

/// Open a PQ envelope with this node's epoch keys (newest label first, each with its own
/// `ad_req`) and parse the `WorkerRequest::PqPrf` inside. Returns the request and the label of
/// the key that opened it (wire-formats §2.9, worker step 1).
pub(crate) fn decrypt_and_parse_pq_request(
    snapshot: &Snapshot,
    ct_bytes: &[u8],
    ctx: &mut RequestContext,
) -> Result<(PqPrfRequest, u64), Outcome> {
    let decrypt_start = Instant::now();
    let ct = match bcs::from_bytes::<Ciphertext>(ct_bytes) {
        Ok(Ciphertext::XWing(ct)) => ct,
        Ok(_) => return Err(bad_request("PQ envelope must be an X-Wing ciphertext".to_string())),
        Err(e) => return Err(bad_request(format!("bcs decode PQ envelope failed: {}", e))),
    };
    let labels = snapshot.pq_epoch_labels_desc();
    let opened = labels.iter().find_map(|&label| {
        let dk = snapshot.pq_epoch_dk(label)?;
        pke_xwing::decrypt(dk, &ct, &pq_prf_request_ad(label))
            .ok()
            .map(|pt| (pt, label))
    });
    ctx.decrypt_ms = Some(decrypt_start.elapsed().as_millis() as u64);
    let Some((req_bytes, label)) = opened else {
        return Err(no_epoch_key(&labels));
    };
    ctx.epoch = Some(label);
    let request = match bcs::from_bytes::<WorkerRequest>(&req_bytes) {
        Ok(WorkerRequest::PqPrf(req)) => req,
        Ok(_) => {
            return Err(bad_request(
                "a PQ envelope carries only WorkerRequest::PqPrf (tag 4)".to_string(),
            ))
        }
        Err(e) => return Err(bad_request(format!("bcs decode WorkerRequest failed: {}", e))),
    };
    if request.payload.key_label != label {
        return Err(bad_request(format!(
            "payload key_label {} does not match the envelope's key label {}",
            request.payload.key_label, label
        )));
    }
    Ok((request, label))
}

fn no_epoch_key(labels: &[u64]) -> Outcome {
    let body = if labels.is_empty() {
        "this node holds no post-quantum epoch key; it sits out of PQ requests until it \
         registers a key for a new epoch"
            .to_string()
    } else {
        format!(
            "no post-quantum epoch key of this node opens the request (key labels held: {:?})",
            labels
        )
    };
    Outcome::RejectedWithBody {
        reason: Reason::ServiceUnavailable,
        detail: Some(body.clone()),
        body,
    }
}

pub(crate) async fn fetch_snapshot(state: &AppState) -> Result<Arc<Snapshot>, Outcome> {
    state
        .provider
        .snapshot()
        .await
        .map_err(|e| Outcome::Rejected {
            reason: Reason::ServiceUnavailable,
            detail: Some(format!("secrets fetch failed: {:#}", e)),
        })
}

fn bad_request(detail: String) -> Outcome {
    Outcome::Rejected {
        reason: Reason::BadRequest,
        detail: Some(detail),
    }
}
