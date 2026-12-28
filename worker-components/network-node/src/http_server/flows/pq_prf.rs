// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! `WorkerRequest::PqPrf`: one partial evaluation of a post-quantum threshold PRF secret
//! (wire-formats §3.5). The envelope was opened with the epoch key registered for
//! `epoch_change` (`request::parse`); this flow does steps 2–5.

use std::time::Instant;

use vss_common::pke::{self, EncryptionKey};
use vss_common::{normalize_account_addr, pke_xwing};

use super::super::outcome::{Outcome, Reason, RequestContext};
use super::super::state::AppState;
use super::forbidden;
use crate::secret_usage;
use ace_state_store::EpochIndex;

use crate::secrets::{epoch_change_str, PqShareEntry, RequestSecrets};
use crate::verify::{self, ContractId, PqPrfRequestPayload};

pub(crate) async fn handle_pq_prf(
    state: &AppState,
    secrets: &dyn RequestSecrets,
    payload: &PqPrfRequestPayload,
    index: &EpochIndex,
    ctx: &mut RequestContext,
) -> Outcome {
    let entry = match preflight(secrets, payload, index).await {
        Ok(entry) => entry,
        Err(outcome) => return outcome,
    };
    let pfn_start = Instant::now();
    let verified = verify::verify_pq_prf(payload, &state.chain_rpc).await;
    ctx.pfn_ms = Some(pfn_start.elapsed().as_millis() as u64);
    if let Err(e) = verified {
        return forbidden(e);
    }
    let start = Instant::now();
    let outcome = respond(payload, &entry);
    ctx.extract_ms = Some(start.elapsed().as_millis() as u64);
    outcome
}

/// Step 2: this node's share of `(keypair_id, epoch_change)`, and the request's static checks.
pub(crate) async fn preflight(
    secrets: &dyn RequestSecrets,
    payload: &PqPrfRequestPayload,
    index: &EpochIndex,
) -> Result<PqShareEntry, Outcome> {
    let keypair_id = keypair_id_str(&payload.keypair_id);
    let epoch_change = &index.epoch_change;
    let held = match index.session_of(&payload.keypair_id) {
        Some(session) => secrets.share(&session).await.map_err(super::super::request::store_unavailable)?,
        None => None,
    };
    let Some(entry) = held else {
        let body = format!(
            "this node holds no share of {} under epoch change {}; it sits out of this secret \
             until the next resharing",
            keypair_id,
            epoch_change_str(epoch_change)
        );
        return Err(Outcome::RejectedWithBody {
            reason: Reason::NotFound,
            detail: Some(body.clone()),
            body,
        });
    };
    if !secret_usage::allows_usage(
        entry.expected_usage,
        secret_usage::USAGE_PILVI_DPRF_13824_Q318,
    ) {
        return Err(bad_request(format!(
            "keypair_id={} usage mask {} does not allow the PQ threshold PRF",
            keypair_id, entry.expected_usage
        )));
    }
    if !matches!(payload.response_enc_key, EncryptionKey::XWing(_)) {
        return Err(bad_request(
            "response_enc_key must be an X-Wing (scheme 2) key".to_string(),
        ));
    }
    if !matches!(payload.contract_id, ContractId::Aptos(_)) {
        return Err(bad_request(
            "PQ PRF requests require an Aptos contract".to_string(),
        ));
    }
    Ok(entry)
}

/// The keypair id as the secrets snapshot keys it: a normalized `0x…` address.
fn keypair_id_str(keypair_id: &[u8; 32]) -> String {
    normalize_account_addr(&format!("0x{}", hex::encode(keypair_id)))
}

/// Steps 4–5: `P = serialize_partial(i, ParEval(s_i, H(x)))`, encrypted to the client's
/// response key under `ad_resp`. `x` is recomputed from the payload, never taken from the client.
pub(crate) fn respond(payload: &PqPrfRequestPayload, entry: &PqShareEntry) -> Outcome {
    let partial = partial_bytes(payload, entry);
    let EncryptionKey::XWing(ek) = &payload.response_enc_key else {
        return bad_request("response_enc_key must be an X-Wing (scheme 2) key".to_string());
    };
    let ct = match pke_xwing::encrypt(ek, &partial, &payload.response_ad()) {
        Ok(ct) => ct,
        Err(e) => return internal(format!("encrypt PQ response: {:#}", e)),
    };
    match bcs::to_bytes(&pke::Ciphertext::XWing(ct)) {
        Ok(b) => Outcome::Ok {
            share_hex: hex::encode(b),
        },
        Err(e) => internal(format!("bcs encode PQ response: {}", e)),
    }
}

/// The partial's wire bytes (pilvi SPEC.md §4): `01 02 i ‖ 3040 B`.
pub(crate) fn partial_bytes(payload: &PqPrfRequestPayload, entry: &PqShareEntry) -> Vec<u8> {
    let y = pilvi::hash_input(&payload.derivation_input());
    let c = pilvi::par_eval(&entry.share, &y);
    pilvi::serialize_partial(entry.share.index(), &c)
}

fn bad_request(detail: String) -> Outcome {
    Outcome::Rejected {
        reason: Reason::BadRequest,
        detail: Some(detail),
    }
}

fn internal(detail: String) -> Outcome {
    Outcome::Rejected {
        reason: Reason::Internal,
        detail: Some(detail),
    }
}
