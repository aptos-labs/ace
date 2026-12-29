// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** The node profile a `node new` form describes. */

import type { TrackedNode } from '../config.js';
import type { NodeProfile } from '../new-profile.js';
import { modeOf, platformOf, type ParsedNodeForm, type Scheme } from '../node-schemes/index.js';
import { runtimeDefaults } from '../node-schemes/defaults.js';
import { s3Credentials } from '../node-runtime/launch.js';
import type { NetworkDetails } from './network.js';

function required<T>(v: T | undefined, label: string): T {
    if (v === undefined || v === '') throw new Error(`Missing ${label}.`);
    return v;
}

function platformConfig(scheme: Scheme, f: ParsedNodeForm): Pick<TrackedNode, 'gcp' | 'docker' | 'local'> {
    const ports = () => ({ port: required(f.port, 'user port (--port)'), peerPort: required(f.peerPort, 'peer port (--peer-port)') });
    switch (scheme) {
        case 'gcp-cloudrun-microservices':
            return { gcp: {
                project:               required(f.project, 'GCP project (--project)'),
                region:                required(f.region, 'Cloud Run region (--region)'),
                maintainerServiceName: required(f.maintainerServiceName, 'Maintainer service name'),
                handlerServiceName:    required(f.handlerServiceName, 'Handler service name'),
                handlerMaxInstances:   f.handlerMaxInstances ?? 10,
            } };
        case 'docker-monolith':
            return { docker: { containerName: required(f.containerName, 'container name (--container-name)'), ...ports() } };
        case 'local-build-monolith':
            return { local: { repoPath: required(f.repoPath, 'repo path (--repo-path)'), ...ports(), logMaxMb: f.logMaxMb ?? 50 } };
        case 'metadata-management-only':
            return {};
    }
}

/** The profile of a new node: what the form sets, and the scheme's defaults for the rest. */
export function nodeFromForm(
    scheme: Scheme, f: ParsedNodeForm, net: NetworkDetails, profile: NodeProfile, nodeRpcUrl?: string,
): TrackedNode {
    const d = runtimeDefaults(scheme, { alias: f.alias, accountAddr: profile.accountAddr, port: f.port, peerPort: f.peerPort });
    return {
        rpcUrl:        net.rpcUrl,
        nodeRpcUrl:    nodeRpcUrl && nodeRpcUrl !== net.rpcUrl ? nodeRpcUrl : undefined,
        aceAddr:       net.aceAddr,
        rpcApiKey:     f.rpcApiKey ?? net.rpcApiKey,
        accountAddr:   profile.accountAddr,
        accountSk:     profile.accountSk,
        alias:         f.alias,
        userEndpoint:  f.userEndpoint ?? d.userEndpoint,
        peerEndpoint:  f.peerEndpoint ?? d.peerEndpoint,
        stateStore:    f.stateStore ?? d.stateStore,
        stateStoreS3:  s3Credentials(f),
        image:         f.image || undefined,
        platform:      platformOf(scheme),
        mode:          modeOf(scheme),
        ...platformConfig(scheme, f),
        gasStationKey: f.gasStationKey ?? net.gasStationKey,
        chainRpc:      f.chainRpc && Object.keys(f.chainRpc).length > 0 ? f.chainRpc : undefined,
    };
}
