// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress } from "@aptos-labs/ts-sdk";

import * as pke from "../pke";
import * as pilvi from "../pilvi";
import type * as networkView from "../network-view";
import { encryptRequest, openResponse } from "./envelope";
import { PqPrfRequestPayload } from "./payload";

/** How long a worker has to answer one request, body included. */
export const WORKER_TIMEOUT_MS = 8000;

/** What the request to one worker needs. */
export interface WorkerQuery {
    node: networkView.NodeView;
    slot: number;
    epoch: number;
    epochChange: AccountAddress;
    payload: PqPrfRequestPayload;
    requestBytes: Uint8Array;
    responseDecryptionKey: pke.DecryptionKey;
    fetch: typeof globalThis.fetch;
}

/**
 * Send the request to one worker and return its checked partial. Otherwise throws an `Error`
 * whose message is what happened: not registered, `HTTP <status>` with the node's reason, a
 * network error, no response in time, or the reason the response did not decrypt or decode.
 */
export async function queryWorker(q: WorkerQuery): Promise<pilvi.Partial> {
    const { node, epoch, epochChange, requestBytes } = q;
    if (node.epochKey === undefined || node.endpoint === undefined) {
        throw new Error("not registered with the current epoch change");
    }
    const body = await encryptRequest({ workerPqKey: node.epochKey, epoch, epochChange, requestBytes });
    const reply = await post(q.fetch, node.endpoint, body);
    if (!reply.ok) throw new Error(httpFailure(reply));
    return openResponse({ bodyHex: reply.text, payload: q.payload, responseDecryptionKey: q.responseDecryptionKey, slot: q.slot });
}

type Reply = { ok: boolean; status: number; statusText: string; text: string };

/** POST `body` and read the whole reply, within `WORKER_TIMEOUT_MS`. */
async function post(fetchImpl: typeof globalThis.fetch, endpoint: string, body: string): Promise<Reply> {
    const ctrl = new AbortController();
    const tid = setTimeout(() => ctrl.abort(), WORKER_TIMEOUT_MS);
    try {
        const resp = await fetchImpl(endpoint, { method: "POST", body, signal: ctrl.signal });
        const text = resp.ok ? await resp.text() : await resp.text().catch(() => "");
        return { ok: resp.ok, status: resp.status, statusText: resp.statusText, text };
    } catch (e) {
        if (ctrl.signal.aborted) throw new Error(`no response within ${WORKER_TIMEOUT_MS / 1000} s`);
        throw new Error(`network error: ${errorText(e)}`);
    } finally {
        clearTimeout(tid);
    }
}

/** `HTTP 404 Not Found: <the node's reason>`, on one line and at most 300 characters of reason. */
function httpFailure(reply: Reply): string {
    const status = `HTTP ${reply.status}${reply.statusText ? ` ${reply.statusText}` : ""}`;
    const reason = reply.text.replace(/\s+/g, " ").trim().slice(0, 300);
    return reason ? `${status}: ${reason}` : status;
}

/** An error's message, with its cause's (`fetch failed (connect ECONNREFUSED …)`). */
function errorText(e: unknown): string {
    if (!(e instanceof Error)) return String(e);
    const cause = e.cause instanceof Error ? e.cause.message || (e.cause as { code?: string }).code : undefined;
    return cause ? `${e.message} (${cause})` : e.message;
}
