// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use crate::secrets::Snapshot;
use crate::verify::{
    BasicFlowRequest, CustomFlowRequest, DecryptionCustomFlowRequest, WorkerRequest,
};

use super::super::flows;
use super::super::outcome::{Outcome, Reason, RequestContext};
use super::super::state::AppState;
use super::metadata;

pub(crate) async fn dispatch_request(
    state: &AppState,
    snapshot: &Snapshot,
    request: WorkerRequest,
    ctx: &mut RequestContext,
) -> Outcome {
    match request {
        WorkerRequest::DecryptionBasicFlow(req) => {
            metadata::record_basic(ctx, &req);
            let primitive = req.primitive;
            let v1 = BasicFlowRequest {
                payload: req.payload,
                proof: req.proof,
            };
            flows::handle_basic_flow(state, snapshot, v1, primitive, ctx).await
        }
        WorkerRequest::DecryptionCustomFlow(req) => {
            dispatch_custom(state, snapshot, req, ctx).await
        }
        WorkerRequest::ThresholdVrf(req) => {
            metadata::record_vrf(ctx, &req);
            flows::handle_threshold_vrf(state, snapshot, req, ctx).await
        }
        WorkerRequest::Reconstruction(req) => {
            metadata::record_reconstruction(ctx, &req);
            flows::handle_reconstruction(state, snapshot, req, ctx).await
        }
        WorkerRequest::PqPrf(req) => {
            metadata::record_pq_prf(ctx, &req);
            Outcome::Rejected {
                reason: Reason::BadRequest,
                detail: Some(
                    "WorkerRequest::PqPrf must come in the PQ envelope (X-Wing to pq_share_key)"
                        .to_string(),
                ),
            }
        }
    }
}

async fn dispatch_custom(
    state: &AppState,
    snapshot: &Snapshot,
    req: DecryptionCustomFlowRequest,
    ctx: &mut RequestContext,
) -> Outcome {
    metadata::record_custom(ctx, &req);
    let primitive = req.primitive;
    let v1 = CustomFlowRequest {
        keypair_id: req.keypair_id,
        epoch: req.epoch,
        contract_id: req.contract_id,
        label: req.label,
        enc_pk: req.enc_pk,
        proof: req.proof,
    };
    flows::handle_custom_flow(state, snapshot, v1, primitive, ctx).await
}
