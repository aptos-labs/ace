// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** The TOML forms of `node new` / `node edit`, one per scheme. */

import { CLI } from '../cli-name.js';
import type { ChainRpcOverrides } from '../config.js';
import { checkoutReleaseMajor, noReleaseImageNote } from '../node-image.js';
import type { SchemeDefaults } from './defaults.js';
import type { Scheme } from './index.js';
import {
    HEADER_READONLY_NOTE, aliasLine, commentBlock, commentedStringLine, nullableLine, numberLine, renderChainRpcBlock, stringLine,
} from './lines.js';
import { endpointLines, portLines, s3Lines, stateStoreLine } from './pq-lines.js';

/** Inputs shared by all template generators. */
export interface TemplateInputs {
    /** This node's identity (auto-generated). Shown read-only in the form. */
    identity: { accountAddr: string };
    /** Deployment blob values, used for the read-only block + key pre-fill. */
    blob: {
        rpcUrl:         string;
        aceAddr:        string;
        rpcApiKey?:     string;
        gasStationKey?: string;
        /** Docker-only: rpcUrl rewritten for the container's view of the host. */
        nodeRpcUrl?:    string;
    };
    /** Auto-suggested defaults for the scheme-specific block. */
    defaults: SchemeDefaults;
    /** Pre-filled editable values when seeding from an existing node (edit path). */
    existing?: ExistingValues;
}

export interface ExistingValues extends SchemeDefaults {
    alias?:             string;
    rpcApiKey?:         string;
    gasStationKey?:     string;
    chainRpc?:          ChainRpcOverrides;
    stateStore?:        string;
    s3AccessKeyId?:     string;
    s3SecretAccessKey?: string;
    userEndpoint?:      string;
    peerEndpoint?:      string;
}

function readonlyIdentityBlock(t: TemplateInputs): string {
    return [
        `# ── Read-only identity / deployment binding (do NOT uncomment) ────────────────`,
        `#  accountAddr     = "${t.identity.accountAddr}"`,
        `#  aceAddr         = "${t.blob.aceAddr}"`,
        ...(t.blob.nodeRpcUrl ? ['#  rpcUrl is the admin-facing RPC URL.'] : []),
        `#  rpcUrl          = "${t.blob.rpcUrl}"`,
        ...(t.blob.nodeRpcUrl ? ['#  nodeRpcUrl is the container-facing RPC URL.', `#  nodeRpcUrl      = "${t.blob.nodeRpcUrl}"`] : []),
    ].join('\n');
}

function keyLines(t: TemplateInputs): string {
    return [
        nullableLine('rpcApiKey', t.existing?.rpcApiKey ?? t.blob.rpcApiKey, 'AG-yourkey...', [
            'Deployment API key passed as --ace-deployment-apikey.',
            'Pre-filled from the deployment blob when present.',
            'Comment out to use anonymous RPC, subject to public IP rate limits.',
        ]),
        nullableLine('gasStationKey', t.existing?.gasStationKey ?? t.blob.gasStationKey, 'gsk-yourkey...', [
            'Gas station key passed as --ace-deployment-gaskey.',
            'Pre-filled from the deployment blob when present.',
            'Comment out if you have no gas station.',
        ]),
    ].join('\n');
}

function header(scheme: Scheme, description: string[], t: TemplateInputs): string {
    return [
        `# ${CLI} node — scheme: ${scheme}`,
        '#',
        ...(description.length ? [commentBlock(description), '#'] : []),
        '# Edit the values below, then save and quit your editor.',
        HEADER_READONLY_NOTE,
        '#',
        readonlyIdentityBlock(t),
        '#',
        '# ── Editable fields ───────────────────────────────────────────────────────────',
        '',
    ].join('\n');
}

/** The node's image, else the default; empty, with how to build one, when there is neither. */
function imageLine(t: TemplateInputs): string {
    const image = t.existing?.image ?? t.defaults.image;
    if (!image) return stringLine('image', '', noReleaseImageNote(checkoutReleaseMajor()));
    return stringLine('image', image, `Docker image. List options with \`${CLI} image ls\`.`);
}

export function generateTemplate(scheme: Scheme, t: TemplateInputs): string {
    switch (scheme) {
        case 'gcp-cloudrun-microservices': return generateGcpMicroservices(t);
        case 'docker-monolith':            return generateDockerMonolith(t);
        case 'local-build-monolith':       return generateLocalBuildMonolith(t);
        case 'metadata-management-only':   return generateMetadataManagementOnly(t);
    }
}

function gcpServiceLines(t: TemplateInputs): string[] {
    const e = t.existing ?? {}, d = t.defaults;
    return [
        stringLine('project', e.project ?? d.project ?? '', [
            'GCP project ID.', 'Default comes from `gcloud config get-value project`.', 'List projects with `gcloud projects list`.',
        ]),
        stringLine('region', e.region ?? d.region ?? 'us-central1', 'Cloud Run region. List regions with `gcloud run regions list`.'),
        stringLine('maintainerServiceName', e.maintainerServiceName ?? d.maintainerServiceName ?? '', [
            'The Maintainer: public Cloud Run service pinned at min=max=1. Its URL is the peer endpoint.',
            'Use lowercase letters, digits, and hyphens. Must start with a letter and be under 50 characters',
            '(its deterministic URL adds the project number).',
        ]),
        stringLine('handlerServiceName', e.handlerServiceName ?? d.handlerServiceName ?? '', [
            'The Handler: public Cloud Run service that scales. Its URL is the user endpoint.',
            'Use the same naming rules as maintainerServiceName.',
        ]),
        numberLine('handlerMaxInstances', e.handlerMaxInstances ?? d.handlerMaxInstances ?? 10, [
            'Cloud Run autoscaling cap on the Handler.', 'Higher means more throughput and more cost.',
        ]),
    ];
}

function generateGcpMicroservices(t: TemplateInputs): string {
    const e = t.existing ?? {};
    return `${header('gcp-cloudrun-microservices', [
        'Deploys a Handler + Maintainer pair. The Handler serves user requests (the user endpoint) and',
        'scales 1..handlerMaxInstances. The Maintainer runs the protocols and serves what the other',
        'nodes pull (the peer endpoint); it is public and pinned at min=max=1. Both open the same state',
        'store. Saving emits the deploy script.',
    ], t)}
${aliasLine(e.alias)}
${imageLine(t)}
${gcpServiceLines(t).join('\n')}
${stateStoreLine('gcp-cloudrun-microservices', e.stateStore)}
${s3Lines(e)}
${endpointLines('gcp-cloudrun-microservices', e)}
${keyLines(t)}

${renderChainRpcBlock(e.chainRpc, 'Applies to the Handler (the Maintainer doesn\'t make per-request chain calls).')}
`;
}

function generateDockerMonolith(t: TemplateInputs): string {
    const e = t.existing ?? {}, d = t.defaults;
    return `${header('docker-monolith', [
        'Runs one ACE node as a Docker container on this machine. Saving emits the `docker run` command.',
    ], t)}
${aliasLine(e.alias)}
${imageLine(t)}
${stringLine('containerName', e.containerName ?? d.containerName ?? '', [
    '`docker run --name` value. Must be unique on this host.',
    "List existing containers with `docker ps -a --format '{{.Names}}'`.",
])}
${portLines(t)}
${stateStoreLine('docker-monolith', e.stateStore)}
${endpointLines('docker-monolith', e)}
${keyLines(t)}

${renderChainRpcBlock(e.chainRpc)}
`;
}

function generateLocalBuildMonolith(t: TemplateInputs): string {
    const e = t.existing ?? {}, d = t.defaults;
    return `${header('local-build-monolith', [
        'Builds and runs the network-node binary directly from a checked-out repo. Saving runs',
        '`cargo build --release` then starts the binary in the background with a logrotate config installed.',
    ], t)}
${aliasLine(e.alias)}
${commentedStringLine('image', '(ignored)', 'Local builds use the binary at `<repoPath>/target/release/network-node`.')}
${stringLine('repoPath', e.repoPath ?? d.repoPath ?? '', 'Path to a checked-out ACE repo.')}
${portLines(t)}
${stateStoreLine('local-build-monolith', e.stateStore)}
${endpointLines('local-build-monolith', e)}
${numberLine('logMaxMb', e.logMaxMb ?? d.logMaxMb ?? 50, 'Logrotate threshold in MB. Rotates when the log exceeds this size.')}
${keyLines(t)}

${renderChainRpcBlock(e.chainRpc)}
`;
}

function generateMetadataManagementOnly(t: TemplateInputs): string {
    const e = t.existing ?? {};
    return `${header('metadata-management-only', [
        'Use this for externally managed nodes. The CLI stores credentials and on-chain metadata only, and',
        'prints the command to run the node with. It will not emit gcloud/docker commands, start a local',
        'process, or change image versions: that belongs to the deployment system that runs the node.',
    ], t)}
${aliasLine(e.alias)}
${stateStoreLine('metadata-management-only', e.stateStore)}
${endpointLines('metadata-management-only', e)}
${keyLines(t)}

${renderChainRpcBlock(e.chainRpc, 'Your deployment system must apply these values to the runtime.')}
`;
}
