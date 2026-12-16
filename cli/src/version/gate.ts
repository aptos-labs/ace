// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import type { AccountAddress } from '@aptos-labs/ts-sdk';
import type { networkView } from '@aptos-labs/ace-sdk';

import type { NetworkClient } from '../network-client.js';
import { formatVetting, vetVersion } from './vetting.js';

export type GateDecision = { allowed: boolean; lines: string[] };

export const SKIP_VETTING_FLAG = '--skip-version-vetting';

/**
 * Whether this node may back (propose or vote for) a spec naming `target` as the next version.
 * Staying on the current version needs nothing; a switch needs `target` to pass vetting, unless
 * the operator passed `--skip-version-vetting` (then it is allowed with a warning).
 */
export async function versionSwitchGate(args: {
    client: NetworkClient;
    view: networkView.StateView;
    target: AccountAddress;
    skipVetting?: boolean;
    log?: (line: string) => void;
}): Promise<GateDecision> {
    const { client, view, target } = args;
    if (target.equals(view.version)) return { allowed: true, lines: [] };
    const x = target.toStringLong();
    if (args.skipVetting) {
        return {
            allowed: true,
            lines: [`⚠ WARNING: ${SKIP_VETTING_FLAG}: backing a switch to version ${x} WITHOUT vetting it.`],
        };
    }
    const result = await vetVersion({ aptos: client.aptos, core: client.coreAddr, version: x, log: args.log });
    const lines = formatVetting(result);
    if (!result.passed) {
        lines.push(`Refusing to back a switch to a version that fails vetting (override: ${SKIP_VETTING_FLAG}).`);
    }
    return { allowed: result.passed, lines };
}
