// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import * as pilvi from "../pilvi";

/** What a worker that gave a valid partial did. */
const PARTIAL_RECEIVED = "partial received";

export type Collected = {
    responses: Array<{ slot: number; partial: pilvi.Partial }>;
    /** Per committee slot, once that worker has answered or failed: `PARTIAL_RECEIVED` or why not. */
    outcomes: Array<string | undefined>;
    /** The robust-decoded PRF value, if some t + f responders agree on every t-subset. */
    decoded: Uint8Array | undefined;
};

/**
 * Query the n workers concurrently and robust-decode their partials (SPEC.md §5): first as soon
 * as t + f valid partials are in (the common, all-honest case), otherwise once every worker has
 * answered or failed. `query(slot)` returns the worker's checked partial or throws why not.
 */
export async function collectAndDecode(
    committee: { n: number; t: number; f: number },
    query: (slot: number) => Promise<pilvi.Partial>,
): Promise<Collected> {
    const { n, t, f } = committee;
    const need = t + f;
    const out: Collected = { responses: [], outcomes: new Array(n).fill(undefined), decoded: undefined };
    let triedWith = -1;
    const tryDecode = () => {
        if (out.decoded !== undefined || out.responses.length < need || out.responses.length === triedWith) return;
        triedWith = out.responses.length;
        try {
            out.decoded = pilvi.robustDecode(out.responses, n, t, f);
        } catch (e) {
            if (!(e instanceof pilvi.PilviError) || e.kind !== "NoConsistentSet") throw e;
        }
    };

    await new Promise<void>((resolve, reject) => {
        let pending = n;
        const settle = () => {
            pending--;
            if (out.decoded !== undefined || pending === 0) resolve();
        };
        for (let slot = 0; slot < n; slot++) {
            query(slot)
                .then((partial) => {
                    out.outcomes[slot] = PARTIAL_RECEIVED;
                    out.responses.push({ slot, partial });
                    if (out.responses.length === need || pending === 1) tryDecode();
                })
                .catch((e) => {
                    out.outcomes[slot] = e instanceof Error ? e.message : String(e);
                    if (pending === 1) tryDecode();
                })
                .then(settle, reject);
        }
    });
    tryDecode();
    return out;
}

/**
 * Why `collected` has no value, then one line per worker: `worker(slot)` (who it is) and what it
 * did.
 */
export function decodeFailure(
    collected: Collected,
    committee: { n: number; t: number; f: number },
    worker: (slot: number) => string,
): string {
    const { n, t, f } = committee;
    const need = t + f;
    const got = collected.responses.length;
    const why = got < need
        ? `only ${got} valid response${got === 1 ? "" : "s"}, need ${need}`
        : `no ${need} of ${got} valid responses agree on every ${t}-subset`;
    const lines = collected.outcomes.map((outcome, slot) => `\n  ${worker(slot)}: ${outcome ?? "no answer yet"}`);
    return `${why} (n=${n}, t=${t}, f=${f}); refusing to output a value${lines.join("")}`;
}
