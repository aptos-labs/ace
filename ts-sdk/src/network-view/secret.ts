// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress, Deserializer, Serializer } from "@aptos-labs/ts-sdk";
import { SecretRequest } from "../network";

/**
 * Mirrors `ace::secret_usage::Secret`: a secret the committee holds. `keypairId` (the `pq_dkg`
 * session that created it) is its permanent id; `session` is the DKG or DKR session whose output
 * its current holders store.
 */
export class Secret {
    constructor(
        readonly keypairId: AccountAddress,
        readonly session: AccountAddress,
        readonly expectedUsage: bigint,
        readonly note: string,
    ) {}

    static deserialize(d: Deserializer): Secret {
        const keypairId = AccountAddress.deserialize(d);
        const session = AccountAddress.deserialize(d);
        const expectedUsage = d.deserializeU64();
        const note = d.deserializeStr();
        return new Secret(keypairId, session, expectedUsage, note);
    }

    serialize(s: Serializer): void {
        this.keypairId.serialize(s);
        this.session.serialize(s);
        s.serializeU64(this.expectedUsage);
        s.serializeStr(this.note);
    }
}

/** BCS of `ace::secret_usage::SecretRequest`: `u64 expected_usage ‖ String note`. */
export function serializeSecretRequest(s: Serializer, r: SecretRequest): void {
    s.serializeU64(r.expectedUsage);
    s.serializeStr(r.note);
}
