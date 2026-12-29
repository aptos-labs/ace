// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** Default values of the `node new` form, per scheme. */

import { DOCKER_HOST_ALIAS } from '../node-runtime/docker.js';
import { defaultLocalStateDir, fileStoreUrl } from '../node-runtime/state-store.js';
import type { Scheme } from './index.js';

export interface SchemeDefaults {
    image?:                  string;
    project?:                string;
    region?:                 string;
    maintainerServiceName?:  string;
    handlerServiceName?:     string;
    handlerMaxInstances?:    number;
    port?:                   string;
    peerPort?:               string;
    containerName?:          string;
    repoPath?:               string;
    logMaxMb?:               number;
}

/** Service / container names from the deployment's core address and the node's account. */
export function defaultNamePrefix(aceAddr: string, accountAddr: string): string {
    const a = aceAddr.replace(/^0x/i, '').slice(0, 6);
    const b = accountAddr.replace(/^0x/i, '').slice(0, 6);
    return `ace-${a}-${b}`;
}

export const SUFFIX_MONOLITH = 'mono';
export const SUFFIX_MAINTAINER = 'ms-secret-maintainer';
export const SUFFIX_HANDLER = 'ms-req-handler';

export interface DefaultExtras {
    defaultGcpProject?: string;
    defaultRepoPath?: string;
    /** Free user and peer ports on this machine (local and Docker schemes). */
    ports?: [string, string];
}

export function defaultsFor(
    scheme: Scheme,
    blob: { aceAddr: string },
    profile: { accountAddr: string },
    fallbackImage: string,
    extras: DefaultExtras = {},
): SchemeDefaults {
    const prefix = defaultNamePrefix(blob.aceAddr, profile.accountAddr);
    const [port, peerPort] = extras.ports ?? ['19000', '19001'];
    switch (scheme) {
        case 'gcp-cloudrun-microservices':
            return {
                image: fallbackImage,
                project: extras.defaultGcpProject,
                region: 'us-central1',
                maintainerServiceName: `${prefix}-${SUFFIX_MAINTAINER}`,
                handlerServiceName:    `${prefix}-${SUFFIX_HANDLER}`,
                handlerMaxInstances:   10,
            };
        case 'docker-monolith':
            return { image: fallbackImage, port, peerPort, containerName: `${prefix}-${SUFFIX_MONOLITH}` };
        case 'local-build-monolith':
            return { repoPath: extras.defaultRepoPath, port, peerPort, logMaxMb: 50 };
        case 'metadata-management-only':
            return {};
    }
}

/** The state store and endpoints a scheme starts from when the form leaves them unset. */
export interface RuntimeDefaults {
    stateStore?: string;
    userEndpoint?: string;
    peerEndpoint?: string;
}

/**
 * Local build: a fresh `file://` directory under `~/.ace/state`, and both endpoints on
 * 127.0.0.1. Docker: the same, except that the peer endpoint is how the other containers reach
 * this machine. Other schemes have no defaults.
 */
export function runtimeDefaults(
    scheme: Scheme,
    v: { alias?: string; accountAddr: string; port?: string; peerPort?: string },
): RuntimeDefaults {
    if (scheme !== 'local-build-monolith' && scheme !== 'docker-monolith') return {};
    const peerHost = scheme === 'docker-monolith' ? DOCKER_HOST_ALIAS : '127.0.0.1';
    return {
        stateStore: fileStoreUrl(defaultLocalStateDir(v.alias, v.accountAddr)),
        userEndpoint: v.port ? `http://127.0.0.1:${v.port}` : undefined,
        peerEndpoint: v.peerPort ? `http://${peerHost}:${v.peerPort}` : undefined,
    };
}
