// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * The GCP scheme: Cloud Run microservices. A Cloud Run service exposes one port, and a node
 * serves two (the user port and the peer port), so a node is two services:
 *
 *   - the **Handler** (`--mode handler`) serves `POST /`: its URL is the user endpoint. It scales.
 *   - the **Maintainer** (`--mode maintainer`) serves what the protocols serve the other nodes:
 *     its URL is the peer endpoint, so it is public. Pinned at min=max=1: two maintainers must
 *     never share a state store. It registers both endpoints in the core at startup.
 *
 * Both open the same state store, which must therefore be reachable from both (`redis://`,
 * `postgres://` or `s3://`).
 */

import type { ChainRpcOverrides, S3Credentials } from '../config.js';
import type { NodeLaunch } from './run-args.js';
import { storeHosts } from './state-store.js';

/** The port Cloud Run sends requests to. */
export const CLOUD_RUN_PORT = 8080;

/** Default VPC egress config used when a private RPC URL or state store host is detected. */
export const DEFAULT_VPC_NETWORK = 'default';
export const DEFAULT_VPC_SUBNET = 'default';
export const DEFAULT_VPC_EGRESS = 'private-ranges-only';

/** Cloud Run's max concurrent in-flight requests per container (its documented max). */
export const DEFAULT_CONTAINER_CONCURRENCY = 1000;

export interface GcpServices {
    project: string;
    region: string;
    maintainerServiceName: string;
    handlerServiceName: string;
    handlerMaxInstances: number;
}

/** A node on Cloud Run; endpoints left unset default to the services' Cloud Run URLs. */
export type GcpLaunch = Omit<NodeLaunch, 'userEndpoint' | 'peerEndpoint'> & {
    userEndpoint?: string;
    peerEndpoint?: string;
    stateStoreS3?: S3Credentials;
};

/** An RFC1918 address or a `*.internal` name: reachable from Cloud Run only through the VPC. */
export function isPrivateHost(host: string): boolean {
    if (host.endsWith('.internal')) return true;
    const m = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(host);
    if (!m) return false;
    const a = Number(m[1]), b = Number(m[2]);
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

function urlHost(url: string): string {
    try { return new URL(url).hostname; } catch { return ''; }
}

export function rpcUrlsNeedVpcEgress(chainRpc?: ChainRpcOverrides): boolean {
    if (!chainRpc) return false;
    return [
        chainRpc.aptosMainnetApi, chainRpc.aptosTestnetApi, chainRpc.aptosLocalnetApi,
        chainRpc.aptosShelbynetApi, chainRpc.aptosShelbyPrivateBetaApi,
    ].some(u => typeof u === 'string' && isPrivateHost(urlHost(u)));
}

/** Both services get Direct VPC egress (private ranges only) when anything they reach is private. */
export function gcpNeedsVpcEgress(l: Pick<NodeLaunch, 'rpcUrl' | 'chainRpc' | 'stateStore'>): boolean {
    return rpcUrlsNeedVpcEgress(l.chainRpc) || isPrivateHost(urlHost(l.rpcUrl)) || storeHosts(l.stateStore).some(isPrivateHost);
}

export function vpcFlags(needed: boolean): string[] {
    return needed
        ? [`  --network=${DEFAULT_VPC_NETWORK}`, `  --subnet=${DEFAULT_VPC_SUBNET}`, `  --vpc-egress=${DEFAULT_VPC_EGRESS}`]
        : [];
}

/** Cloud Run's deterministic service URL, known before the service exists. */
export function cloudRunUrl(serviceName: string, projectNumber: string, region: string): string {
    return `https://${serviceName}-${projectNumber}.${region}.run.app`;
}

/** How to create a GCS bucket for a node's state store, with an HMAC key to reach it through the S3 API. */
export function gcsStoreHints(project = 'PROJECT', region = 'REGION'): string[] {
    return [
        'A state store on GCS (S3 API). This CLI does not create cloud resources; for example:',
        `  gcloud storage buckets create gs://BUCKET --project ${project} --location ${region} --soft-delete-duration=0`,
        `  gcloud storage buckets add-iam-policy-binding gs://BUCKET --member serviceAccount:SA_EMAIL --role roles/storage.objectUser`,
        `  gcloud storage hmac create SA_EMAIL --project ${project}     # prints the access ID and secret`,
        'Then: --state-store "s3://BUCKET/node-1?endpoint=https://storage.googleapis.com&region=auto"',
        '      --s3-access-key-id <access ID> --s3-secret-access-key <secret>',
        'Keep bucket versioning off. Memorystore (redis://) and Cloud SQL (postgres://) work too.',
    ];
}
