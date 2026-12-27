// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use std::time::Instant;

use vss_common::pke::Ciphertext;
use vss_common::pke_xwing;

use super::super::outcome::{Outcome, Reason, RequestContext};
use crate::secrets::{epoch_change_str, RequestSecrets};
use crate::verify::{pq_prf_request_ad, PqEnvelope, PqPrfRequestPayload, WorkerRequest};

/// Open a PQ envelope with this node's key for the epoch it names (wire-formats §3.1) and parse
/// the `WorkerRequest::PqPrf` inside. Returns the request and the epoch change that set up that
/// epoch (wire-formats §3.5, step 1).
pub(crate) async fn decrypt_and_parse_pq_request(
    secrets: &dyn RequestSecrets,
    body: &[u8],
    ctx: &mut RequestContext,
) -> Result<(PqPrfRequestPayload, [u8; 32]), Outcome> {
    let decrypt_start = Instant::now();
    let PqEnvelope { epoch, ct } = match bcs::from_bytes(body) {
        Ok(envelope) => envelope,
        Err(e) => return Err(bad_request(format!("bcs decode PQ envelope failed: {}", e))),
    };
    let Ciphertext::XWing(ct) = ct else { return Err(not_a_pq_ciphertext()) };
    let ec = epoch_change_of(secrets, epoch).await?;
    let Some(dk) = secrets.epoch_dk(&ec).await.map_err(store_unavailable)? else {
        return Err(no_epoch_key(epoch));
    };
    let opened = pke_xwing::decrypt(&dk, &ct, &pq_prf_request_ad(&ec));
    ctx.decrypt_ms = Some(decrypt_start.elapsed().as_millis() as u64);
    let Ok(req_bytes) = opened else {
        return Err(bad_request(format!("the envelope does not open with this node's key for epoch {epoch}")));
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

/// The epoch change that set up `epoch`; 503 if this node does not serve that epoch.
async fn epoch_change_of(secrets: &dyn RequestSecrets, epoch: u64) -> Result<[u8; 32], Outcome> {
    match secrets.epoch_change_of(epoch).await.map_err(store_unavailable)? {
        Some(ec) => Ok(ec),
        None => Err(no_epoch_key(epoch)),
    }
}

fn no_epoch_key(epoch: u64) -> Outcome {
    let body = format!(
        "this node holds no post-quantum epoch key for epoch {epoch}: it sits out of that epoch's \
         requests, or the epoch is not current any more"
    );
    Outcome::RejectedWithBody { reason: Reason::ServiceUnavailable, detail: Some(body.clone()), body }
}

/// The envelope's ciphertext is not X-Wing.
fn not_a_pq_ciphertext() -> Outcome {
    bad_request_with_body(
        "this node serves post-quantum requests only: the ciphertext must be X-Wing (scheme 2)".to_string(),
    )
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
