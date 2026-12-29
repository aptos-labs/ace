// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** The deploy script of a Cloud Run node (see `gcp.ts`). */

import {
    CLOUD_RUN_PORT, DEFAULT_CONTAINER_CONCURRENCY, gcpNeedsVpcEgress, vpcFlags, type GcpLaunch, type GcpServices,
} from './gcp.js';
import {
    cloudRunSecretFlags, cloudRunSecretSetup, runtimeConfigJson, secretBindings, secretEnv, type GcpDeployScript,
} from './gcp-secrets.js';
import { chainRpcArgs, deploymentArgs, shellQuote } from './run-args.js';

/** A Docker Hub name (`aptoslabs/ace-node:1.0`) gets its registry; a full image path is kept. */
function imageRef(image: string): string {
    const first = image.split('/')[0]!;
    return image.includes('/') && (first.includes('.') || first.includes(':') || first === 'localhost') ? image : `docker.io/${image}`;
}

interface ServiceSpec {
    name: string;
    minInstances: number;
    maxInstances: number;
    args: string[];
}

function serviceDeploy(s: GcpServices, image: string, spec: ServiceSpec, secretFlags: string[], vpc: string[]): string {
    return [
        `gcloud run deploy ${spec.name}`,
        `  --image ${imageRef(image)}`,
        `  --project ${s.project}`,
        `  --region ${s.region}`,
        `  --allow-unauthenticated`,
        `  --min-instances ${spec.minInstances}`,
        `  --max-instances ${spec.maxInstances}`,
        `  --no-cpu-throttling`,
        `  --concurrency=${DEFAULT_CONTAINER_CONCURRENCY}`,
        ...secretFlags,
        ...vpc,
        `  --args "${spec.args.join(',')}"`,
    ].join(' \\\n');
}

/** The Handler reads the state store from `ACE_CONFIG_JSON`. */
export function handlerArgs(l: GcpLaunch): string[] {
    return ['run', '--mode=handler', `--port=${CLOUD_RUN_PORT}`, ...chainRpcArgs(l.chainRpc, { includeSecrets: false })];
}

/** The Maintainer reads its account key and the state store from `ACE_CONFIG_JSON`; the endpoints come from the script. */
export function maintainerArgs(l: GcpLaunch): string[] {
    return [
        'run', '--mode=maintainer',
        ...deploymentArgs(l, { includeSecrets: false }),
        '--user-endpoint=${USER_ENDPOINT}', '--peer-endpoint=${PEER_ENDPOINT}', `--peer-port=${CLOUD_RUN_PORT}`,
    ];
}

function endpointLines(s: GcpServices, l: GcpLaunch): string[] {
    const user = l.userEndpoint
        ? `USER_ENDPOINT=${shellQuote(l.userEndpoint)}`
        : `USER_ENDPOINT="$(gcloud run services describe ${s.handlerServiceName} --project=${s.project} --region=${s.region} --format='value(status.url)')"`;
    const peer = l.peerEndpoint
        ? `PEER_ENDPOINT=${shellQuote(l.peerEndpoint)}`
        : `PEER_ENDPOINT="https://${s.maintainerServiceName}-\${PROJECT_NUMBER}.${s.region}.run.app"`;
    return [
        `# 2. The node's endpoints: the Handler's URL (user endpoint), and the Maintainer's`,
        `#    deterministic Cloud Run URL (peer endpoint), known before the Maintainer exists.`,
        user,
        peer,
        `echo "User endpoint: $USER_ENDPOINT"`,
        `echo "Peer endpoint: $PEER_ENDPOINT"`,
    ];
}

function peerCheckLines(): string[] {
    return [
        `# 4. The other nodes pull from the peer endpoint: check that it answers.`,
        `for i in 1 2 3 4 5 6 7 8 9 10; do`,
        `  if curl -fsS --max-time 10 "$PEER_ENDPOINT/healthz" >/dev/null; then echo "Peer endpoint answers."; exit 0; fi`,
        `  sleep 3`,
        `done`,
        `echo "The peer endpoint $PEER_ENDPOINT does not answer /healthz; check the Maintainer's logs." >&2`,
        `exit 1`,
    ];
}

/** The deploy script: the Handler, then the endpoints, then the Maintainer, then a reachability check. */
export function gcpDeployCmdMicroservices(s: GcpServices, image: string, l: GcpLaunch): GcpDeployScript {
    const bindings = secretBindings(s.maintainerServiceName, runtimeConfigJson(l), l.stateStoreS3);
    const secretFlags = cloudRunSecretFlags(bindings);
    const vpc = vpcFlags(gcpNeedsVpcEgress(l));
    const handler = { name: s.handlerServiceName, minInstances: 1, maxInstances: s.handlerMaxInstances, args: handlerArgs(l) };
    const maintainer = { name: s.maintainerServiceName, minInstances: 1, maxInstances: 1, args: maintainerArgs(l) };
    const script = [
        `set -e`,
        ``,
        `PROJECT_NUMBER="$(gcloud projects describe ${shellQuote(s.project)} --format='value(projectNumber)')"`,
        `RUN_SA="\${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"`,
        ``,
        ...cloudRunSecretSetup(s.project, bindings),
        `# 1. Deploy the Handler: the user endpoint (POST /). Public, scales 1..${s.handlerMaxInstances}.`,
        serviceDeploy(s, image, handler, secretFlags, vpc),
        ``,
        ...endpointLines(s, l),
        ``,
        `# 3. Deploy the Maintainer: the peer endpoint. Public (the other nodes pull from it), pinned`,
        `#    at min=max=1 (two maintainers must never share a state store). It registers both endpoints.`,
        serviceDeploy(s, image, maintainer, secretFlags, vpc),
        ``,
        ...peerCheckLines(),
    ].join('\n');
    return { display: script, run: script, env: secretEnv(bindings) };
}
