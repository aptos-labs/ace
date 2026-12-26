// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import * as pilvi from "../pilvi";

export type Collected = {
    responses: Array<{ slot: number; partial: pilvi.Partial }>;
    errors: string[];
    /** The robust-decoded PRF value, if some t + f responders agree on every t-subset. */
    decoded: Uint8Array | undefined;
};

/**
 * Query the n workers concurrently and robust-decode their partials (SPEC.md §5): first as soon
 * as t + f valid partials are in (the common, all-honest case), otherwise once every worker has
 * answered or failed. `query(slot)` returns the worker's checked partial or throws.
 */
export async function collectAndDecode(
    committee: { n: number; t: number; f: number },
    query: (slot: number) => Promise<pilvi.Partial>,
    label: (slot: number) => string,
): Promise<Collected> {
    const { n, t, f } = committee;
    const need = t + f;
    const out: Collected = { responses: [], errors: [], decoded: undefined };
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
                    out.responses.push({ slot, partial });
                    if (out.responses.length === need || pending === 1) tryDecode();
                })
                .catch((e) => {
                    out.errors.push(`${label(slot)}: ${e instanceof Error ? e.message : String(e)}`);
                    if (pending === 1) tryDecode();
                })
                .then(settle, reject);
        }
    });
    tryDecode();
    return out;
}

/** Why `collected` has no value, for the error message. */
export function decodeFailure(collected: Collected, committee: { n: number; t: number; f: number }): string {
    const { n, t, f } = committee;
    const need = t + f;
    const got = collected.responses.length;
    const why = got < need
        ? `only ${got} valid responses, need ${need}`
        : `no ${need} of ${got} valid responses agree on every ${t}-subset`;
    const errors = collected.errors.length ? ` (${collected.errors.join("; ")})` : "";
    return `${why} (n=${n}, t=${t}, f=${f}); refusing to output a value${errors}`;
}
