// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress, Serializer } from "@aptos-labs/ts-sdk";
import { bytesToHex } from "@noble/hashes/utils";

import * as pke from "../pke";
import * as pilvi from "../pilvi";
import { PqPrfRequestPayload, requestAd } from "./payload";

/**
 * The HTTP body of a request to one worker: `hex(BCS(PqEnvelope { epoch, ct }))` with
 * `ct = Ciphertext::XWing(Enc(ek, req, ad_req))`. `epoch` is the epoch number in the clear, so the
 * worker finds its key for that epoch at once; `epochChange` binds the ciphertext (`ad_req`).
 */
export async function encryptRequest(args: {
    workerPqKey: pke.EncryptionKey;
    epoch: number | bigint;
    epochChange: AccountAddress;
    requestBytes: Uint8Array;
}): Promise<string> {
    if (args.workerPqKey.scheme !== pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305) {
        throw new Error(`ACE.PQPRF_Aptos: worker epoch key must be X-Wing, got scheme ${args.workerPqKey.scheme}`);
    }
    const ct = await pke.encrypt({
        encryptionKey: args.workerPqKey,
        plaintext: args.requestBytes,
        aad: requestAd(args.epochChange),
    });
    const prefix = new Serializer();
    prefix.serializeU64(args.epoch);
    return bytesToHex(prefix.toUint8Array()) + ct.toHex();
}

/**
 * Open one worker's response body: decrypt under `ad_resp`, parse the partial and check that its
 * header slot is the worker's committee index (SPEC.md §4 index binding). Throws on any mismatch.
 */
export async function openResponse(args: {
    bodyHex: string;
    payload: PqPrfRequestPayload;
    responseDecryptionKey: pke.DecryptionKey;
    slot: number;
}): Promise<pilvi.Partial> {
    const ct = pke.Ciphertext.fromHex(args.bodyHex.trim())
        .unwrapOrThrow(new Error("response is not a ciphertext"));
    if (ct.scheme !== pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305) {
        throw new Error(`response must be X-Wing, got scheme ${ct.scheme}`);
    }
    const pt = (await pke.decrypt({
        decryptionKey: args.responseDecryptionKey,
        ciphertext: ct,
        aad: args.payload.responseAd(),
    })).unwrapOrThrow(new Error("response does not decrypt for this request"));
    const { slot, partial } = pilvi.deserializePartial(pt);
    if (slot !== args.slot) throw new Error(`partial slot ${slot} != committee index ${args.slot}`);
    return partial;
}
