// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use vss_common::pke::EncryptionKey;

use super::super::outcome::{Flow, RequestContext};
use crate::verify::PqPrfRequestPayload;

pub(crate) fn record_pq_prf(ctx: &mut RequestContext, payload: &PqPrfRequestPayload) {
    ctx.flow = Some(Flow::PqPrf);
    ctx.keypair_short = Some(short_hex(&payload.keypair_id));
    ctx.epoch_change = Some(payload.epoch_change);
    ctx.enc_pk_hex = enc_pk_to_hex(&payload.response_enc_key);
}

fn enc_pk_to_hex(ek: &EncryptionKey) -> Option<String> {
    bcs::to_bytes(ek).ok().map(hex::encode)
}

fn short_hex(keypair_id: &[u8; 32]) -> String {
    hex::encode(&keypair_id[..4])
}
