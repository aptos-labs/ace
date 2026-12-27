// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `POST /`: the body is a hex-encoded X-Wing envelope to one of this node's epoch keys holding
//! a BCS `WorkerRequest::PqPrf` (wire-formats §3.1, §3.3). Any other envelope is refused with 400
//! and a text body saying so.

mod body;
mod metadata;
mod parse;

pub(crate) use self::parse::store_unavailable;

use std::time::Instant;

use axum::{body::Bytes, extract::State, response::Response};

use super::flows;
use super::outcome::{finish_response, new_handling_session_id, Outcome, RequestContext};
use super::state::AppState;

pub(crate) async fn handle_request(State(state): State<AppState>, body: Bytes) -> Response {
    let handling_session_id = new_handling_session_id();
    let start = Instant::now();
    let mut ctx = RequestContext::default();
    let outcome = handle_request_inner(&state, &body, &mut ctx).await;
    finish_response(handling_session_id, start, &ctx, outcome)
}

async fn handle_request_inner(state: &AppState, body: &[u8], ctx: &mut RequestContext) -> Outcome {
    let _permit = match body::admit_request(state) {
        Ok(permit) => permit,
        Err(outcome) => return outcome,
    };
    let ct_bytes = match body::decode_request_body(body) {
        Ok(bytes) => bytes,
        Err(outcome) => return outcome,
    };
    if !parse::is_pq_envelope(&ct_bytes) {
        return parse::not_a_pq_envelope();
    }
    handle_pq_envelope(state, &ct_bytes, ctx).await
}

#[cfg(test)]
pub(crate) async fn test_open_pq(
    secrets: &dyn crate::secrets::RequestSecrets,
    ct_bytes: &[u8],
    ctx: &mut RequestContext,
) -> Result<(crate::verify::PqPrfRequestPayload, [u8; 32]), Outcome> {
    parse::decrypt_and_parse_pq_request(secrets, ct_bytes, ctx).await
}

/// PQ envelope (wire-formats §3.1, §3.3): a scheme-2 ciphertext to this node's per-epoch X-Wing
/// key, read from the state store.
async fn handle_pq_envelope(state: &AppState, ct_bytes: &[u8], ctx: &mut RequestContext) -> Outcome {
    let Some(secrets) = state.secrets.as_deref() else { return parse::no_state_store() };
    let (payload, epoch_change) = match parse::decrypt_and_parse_pq_request(secrets, ct_bytes, ctx).await {
        Ok(r) => r,
        Err(outcome) => return outcome,
    };
    metadata::record_pq_prf(ctx, &payload);
    flows::handle_pq_prf(state, secrets, &payload, &epoch_change, ctx).await
}
