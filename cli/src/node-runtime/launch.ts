// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** What a node profile starts its processes with. */

import type { S3Credentials, TrackedNode } from '../config.js';
import { dockerRpcUrl } from './docker.js';
import type { GcpLaunch } from './gcp.js';
import type { NodeLaunch } from './run-args.js';

/** Both S3 fields or neither. */
export function s3Credentials(form: { s3AccessKeyId?: string; s3SecretAccessKey?: string }): S3Credentials | undefined {
    const { s3AccessKeyId: accessKeyId, s3SecretAccessKey: secretAccessKey } = form;
    if (!accessKeyId && !secretAccessKey) return undefined;
    if (!accessKeyId || !secretAccessKey) throw new Error('Set both the S3 access key ID and its secret, or neither.');
    return { accessKeyId, secretAccessKey };
}

function base(node: TrackedNode): Omit<NodeLaunch, 'stateStore' | 'userEndpoint' | 'peerEndpoint'> {
    return {
        rpcUrl:        node.nodeRpcUrl ?? node.rpcUrl,
        aceAddr:       node.aceAddr,
        accountAddr:   node.accountAddr,
        accountSk:     node.accountSk ?? '',
        rpcApiKey:     node.rpcApiKey,
        gasStationKey: node.gasStationKey,
        chainRpc:      node.chainRpc,
    };
}

function requireStore(node: TrackedNode): string {
    if (!node.stateStore) throw new Error('This node profile has no state store: set one with `node edit`.');
    return node.stateStore;
}

export function launchOf(node: TrackedNode): NodeLaunch {
    if (!node.userEndpoint || !node.peerEndpoint) throw new Error('This node profile lacks its user or peer endpoint: set them with `node edit`.');
    return { ...base(node), stateStore: requireStore(node), userEndpoint: node.userEndpoint, peerEndpoint: node.peerEndpoint };
}

/** A container reaches a chain on this machine through the Docker host, also to check localnet requests. */
export function dockerLaunchOf(node: TrackedNode): NodeLaunch {
    const l = launchOf(node);
    if (!node.nodeRpcUrl || l.chainRpc?.aptosLocalnetApi) return l;
    return { ...l, chainRpc: { ...l.chainRpc, aptosLocalnetApi: dockerRpcUrl('http://127.0.0.1:8080/v1') } };
}

/** On Cloud Run, endpoints the profile does not have yet are the services' URLs. */
export function gcpLaunchOf(node: TrackedNode): GcpLaunch {
    return {
        ...base(node), stateStore: requireStore(node), stateStoreS3: node.stateStoreS3,
        userEndpoint: node.userEndpoint, peerEndpoint: node.peerEndpoint,
    };
}
