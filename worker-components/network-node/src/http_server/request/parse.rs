// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use std::time::Instant;

use vss_common::pke::{Ciphertext, SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305};
use vss_common::pke_xwing;

use super::super::outcome::{Outcome, Reason, RequestContext};
use crate::secrets::{epoch_change_str, RequestSecrets};
use crate::verify::{pq_prf_request_ad, PqPrfRequestPayload, WorkerRequest};

/// Whether the request body is a PQ envelope: an X-Wing (scheme 2) `pke::Ciphertext`.
pub(crate) fn is_pq_envelope(ct_bytes: &[u8]) -> bool {
    ct_bytes.first() == Some(&SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305)
}

/// The answer to any other envelope: this node serves post-quantum requests only.
pub(crate) fn not_a_pq_envelope() -> Outcome {
    bad_request_with_body(
        "this node serves post-quantum requests only: the body must be an X-Wing (scheme 2) \
         ciphertext to one of its epoch keys"
            .to_string(),
    )
}

/// Open a PQ envelope with this node's epoch keys (each with its own `ad_req`) and parse the
/// `WorkerRequest::PqPrf` inside. Returns the request and the epoch change of the key that
/// opened it (wire-formats §3.5, step 1).
pub(crate) async fn decrypt_and_parse_pq_request(
    secrets: &dyn RequestSecrets,
    ct_bytes: &[u8],
    ctx: &mut RequestContext,
) -> Result<(PqPrfRequestPayload, [u8; 32]), Outcome> {
    let decrypt_start = Instant::now();
    let ct = match bcs::from_bytes::<Ciphertext>(ct_bytes) {
        Ok(Ciphertext::XWing(ct)) => ct,
        Ok(_) => return Err(bad_request("PQ envelope must be an X-Wing ciphertext".to_string())),
        Err(e) => return Err(bad_request(format!("bcs decode PQ envelope failed: {}", e))),
    };
    let mut held = Vec::new();
    let mut opened = None;
    for ec in secrets.epoch_changes().await.map_err(store_unavailable)?.iter() {
        let Some(dk) = secrets.epoch_dk(ec).await.map_err(store_unavailable)? else { continue };
        held.push(*ec);
        if let Ok(pt) = pke_xwing::decrypt(&dk, &ct, &pq_prf_request_ad(ec)) {
            opened = Some((pt, *ec));
            break;
        }
    }
    ctx.decrypt_ms = Some(decrypt_start.elapsed().as_millis() as u64);
    let Some((req_bytes, ec)) = opened else {
        return Err(no_epoch_key(&held));
    };
    ctx.epoch_change = Some(ec);
    let request = match bcs::from_bytes::<WorkerRequest>(&req_bytes) {
        Ok(WorkerRequest::PqPrf(req)) => req,
        Err(e) => {
            return Err(bad_request_with_body(format!("bcs decode WorkerRequest failed: {e}")))
        }
    };
    if request.epoch_change != ec {
        return Err(bad_request(format!(
            "payload epoch_change {} does not match the epoch change {} of the key that opened the envelope",
            epoch_change_str(&request.epoch_change),
            epoch_change_str(&ec)
        )));
    }
    Ok((request, ec))
}

fn no_epoch_key(held: &[[u8; 32]]) -> Outcome {
    let body = if held.is_empty() {
        "this node holds no post-quantum epoch key; it sits out of PQ requests until it \
         registers a key for a new epoch"
            .to_string()
    } else {
        let held: Vec<String> = held.iter().map(epoch_change_str).collect();
        format!(
            "no post-quantum epoch key of this node opens the request (epoch changes held: {})",
            held.join(", ")
        )
    };
    Outcome::RejectedWithBody {
        reason: Reason::ServiceUnavailable,
        detail: Some(body.clone()),
        body,
    }
}

/// The state store could not be read.
pub(crate) fn store_unavailable(e: anyhow::Error) -> Outcome {
    Outcome::Rejected { reason: Reason::ServiceUnavailable, detail: Some(format!("state store read failed: {:#}", e)) }
}

/// A node started without a state store holds no secrets.
pub(crate) fn no_state_store() -> Outcome {
    let body = "this node has no state store, so it holds no post-quantum secrets".to_string();
    Outcome::RejectedWithBody { reason: Reason::ServiceUnavailable, detail: Some(body.clone()), body }
}

fn bad_request(detail: String) -> Outcome {
    Outcome::Rejected {
        reason: Reason::BadRequest,
        detail: Some(detail),
    }
}

fn bad_request_with_body(body: String) -> Outcome {
    Outcome::RejectedWithBody {
        reason: Reason::BadRequest,
        detail: Some(body.clone()),
        body,
    }
}
