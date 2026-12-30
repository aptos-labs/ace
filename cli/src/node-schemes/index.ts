// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Node deployment schemes for `ace node new` and `ace node edit`.
 *
 * A "scheme" is the (platform, mode) tuple that drives both the wizard's scheme picker and the
 * TOML form the user edits:
 *
 *   * `gcp-cloudrun-microservices`    — platform=gcp,    mode=microservices
 *   * `docker-monolith`               — platform=docker, mode=monolith
 *   * `local-build-monolith`          — platform=local,  mode=monolith
 *   * `metadata-management-only`      — platform unset, mode=metadata-management-only
 *
 * There is no GCP Cloud Run monolith: see `GCP_MONOLITH_REFUSAL`. GCP is unavailable when the
 * deployment is on localnet (Cloud Run can't reach a localhost chain endpoint).
 */

import { escSelect } from '../esc-select.js';
import type { Mode, Platform, TrackedNode } from '../config.js';

export type Scheme =
    | 'gcp-cloudrun-microservices'
    | 'docker-monolith'
    | 'local-build-monolith'
    | 'metadata-management-only';

export const GCP_MONOLITH_REFUSAL =
    'GCP Cloud Run monolith is not supported: a Cloud Run service exposes one port, but a node serves ' +
    'two (its user endpoint on --port and its peer endpoint on --peer-port). Use GCP Cloud Run ' +
    'microservices (--mode microservices): the Handler serves the user endpoint and the Maintainer the peer endpoint.';

export function schemeOf(node: Pick<TrackedNode, 'platform' | 'mode'>): Scheme {
    const mode = node.mode ?? 'monolith';
    if (mode === 'metadata-management-only') return 'metadata-management-only';
    if (node.platform === 'gcp') {
        if (mode !== 'microservices') throw new Error(GCP_MONOLITH_REFUSAL);
        return 'gcp-cloudrun-microservices';
    }
    if (mode === 'microservices') throw new Error(`Platform ${node.platform ?? 'docker'} runs monolith only.`);
    return node.platform === 'local' ? 'local-build-monolith' : 'docker-monolith';
}

export function platformOf(scheme: Scheme): Platform | undefined {
    if (scheme === 'metadata-management-only') return undefined;
    if (scheme.startsWith('gcp-'))    return 'gcp';
    if (scheme.startsWith('docker-')) return 'docker';
    return 'local';
}

export function modeOf(scheme: Scheme): Mode {
    if (scheme === 'metadata-management-only') return 'metadata-management-only';
    return scheme === 'gcp-cloudrun-microservices' ? 'microservices' : 'monolith';
}

/** The scheme picker. Picking an unavailable entry prints why and asks again. */
export async function pickScheme(opts: { isLocalnet: boolean }): Promise<Scheme | null> {
    const choices = schemeChoices(opts.isLocalnet);
    for (;;) {
        const picked = await escSelect({
            message: 'Deployment scheme',
            choices: choices.map(c => ({ name: c.disabled ? `${c.name}  \x1b[2m(unavailable)\x1b[0m` : c.name, value: c.value })),
        });
        const choice = choices.find(c => c.value === picked);
        if (!choice?.disabled) return picked as Scheme | null;
        console.log(`  ${choice.disabled}\n`);
    }
}

function schemeChoices(isLocalnet: boolean): { name: string; value: string; disabled?: string }[] {
    return [
        { name: 'GCP Cloud Run, monolith', value: 'gcp-cloudrun-monolith', disabled: GCP_MONOLITH_REFUSAL },
        {
            name: 'GCP Cloud Run, microservices    — Handler (user endpoint, scales) + Maintainer (peer endpoint)',
            value: 'gcp-cloudrun-microservices',
            disabled: isLocalnet ? 'GCP Cloud Run is unavailable: the deployment is on localnet.' : undefined,
        },
        { name: 'Local Docker container, monolith', value: 'docker-monolith' },
        { name: 'Local build (from source), monolith', value: 'local-build-monolith' },
        {
            name: 'Metadata management only — external runtime; CLI manages credentials/on-chain metadata',
            value: 'metadata-management-only',
        },
    ];
}

export {
    defaultNamePrefix, defaultsFor, SUFFIX_HANDLER, SUFFIX_MAINTAINER, SUFFIX_MONOLITH, type SchemeDefaults,
} from './defaults.js';
export { generateTemplate, type ExistingValues, type TemplateInputs } from './templates.js';
export { parseTemplate, type ParsedNodeForm } from './parse.js';
