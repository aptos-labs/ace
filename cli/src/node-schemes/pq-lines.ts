// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** Form lines for what a PQ node needs: its state store, its two ports and its two endpoints. */

import type { Scheme } from './index.js';
import { nullableLine, stringLine } from './lines.js';
import type { ExistingValues, TemplateInputs } from './templates.js';

const STORE_DOC = 'See docs/operators/state-store.md.';

const STORE_COMMENTS: Record<Scheme, string[]> = {
    'local-build-monolith': [
        'State store (--state-store): where the node keeps its secret shares and epoch keys. A node',
        'without one holds no secrets and takes no part in DKG/DKR. Unset: a fresh file:// directory',
        'under ~/.ace/state named after the alias. Never share one between two nodes.',
        'sqlite://, redis://, postgres:// and s3:// build the node with the backend\'s cargo feature.',
        STORE_DOC,
    ],
    'docker-monolith': [
        'State store (--state-store): where the node keeps its secret shares and epoch keys. Unset: a',
        'fresh file:// directory under ~/.ace/state named after the alias, mounted into the container',
        'at the same path. A file:// or sqlite:// store must be an absolute path on this machine.',
        'Other backends need an image built with their cargo feature. Never share one between two nodes.',
        STORE_DOC,
    ],
    'gcp-cloudrun-microservices': [
        'State store (--state-store), required: the Handler and the Maintainer both open it, so it must',
        'serve several machines: redis://, postgres:// or s3:// (file:// and sqlite:// are refused).',
        'It is passed to both services through Secret Manager. The image must include the backend.',
        'GCS through its S3 API: s3://BUCKET/PREFIX?endpoint=https://storage.googleapis.com&region=auto,',
        'with an HMAC key below (the commands to create both were printed before this form).',
        'Memorystore (redis://) or Cloud SQL (postgres://) on a private IP: both services get VPC egress.',
        STORE_DOC,
    ],
    'metadata-management-only': [
        'State store (--state-store), required: the URL every process of the node opens. file:// and',
        'sqlite:// only work when all of them run on one host. Never share one between two nodes.',
        STORE_DOC,
    ],
};

const STORE_PLACEHOLDER: Record<Scheme, string> = {
    'local-build-monolith': 'file:///path/to/state',
    'docker-monolith': 'file:///path/to/state',
    'gcp-cloudrun-microservices': 's3://my-ace-state/node-1?endpoint=https://storage.googleapis.com&region=auto',
    'metadata-management-only': 'postgres://ace:PASSWORD@db.internal:5432/ace',
};

export function stateStoreLine(scheme: Scheme, existing?: string): string {
    return nullableLine('stateStore', existing, STORE_PLACEHOLDER[scheme], STORE_COMMENTS[scheme]);
}

export function s3Lines(e: ExistingValues): string {
    return [
        nullableLine('s3AccessKeyId', e.s3AccessKeyId, 'GOOG1E...', [
            'Required for an s3:// state store: the key the services read it with (AWS_ACCESS_KEY_ID),',
            'e.g. the access ID of a GCS HMAC key. Passed through Secret Manager.',
        ]),
        nullableLine('s3SecretAccessKey', e.s3SecretAccessKey, '...', 'Its secret (AWS_SECRET_ACCESS_KEY).'),
    ].join('\n');
}

const ENDPOINT_DEFAULTS: Record<Scheme, [string, string]> = {
    'local-build-monolith': ['Unset: http://127.0.0.1:<port>.', 'Unset: http://127.0.0.1:<peerPort>.'],
    'docker-monolith': [
        'Unset: http://127.0.0.1:<port>.',
        'Unset: http://host.docker.internal:<peerPort>, where the other containers on this machine reach it.',
    ],
    'gcp-cloudrun-microservices': [
        "Unset: the Handler's Cloud Run URL.",
        "Unset: the Maintainer's Cloud Run URL, https://<maintainerServiceName>-<project number>.<region>.run.app.",
    ],
    'metadata-management-only': ['Required.', 'Required.'],
};

/** The two endpoints the node registers in the core (`worker_config`). */
export function endpointLines(scheme: Scheme, e: ExistingValues): string {
    const [userDefault, peerDefault] = ENDPOINT_DEFAULTS[scheme];
    return [
        nullableLine('userEndpoint', e.userEndpoint, 'https://node1.example.com', [
            'User endpoint (--user-endpoint): the URL clients send requests to.', userDefault,
        ]),
        nullableLine('peerEndpoint', e.peerEndpoint, 'https://peer.node1.example.com', [
            'Peer endpoint (--peer-endpoint): the URL the other nodes pull from. It must be reachable by',
            'every other node of the committee.', peerDefault,
        ]),
    ].join('\n');
}

export function portLines(t: TemplateInputs): string {
    const e = t.existing ?? {}, d = t.defaults;
    return [
        stringLine('port', e.port ?? d.port ?? '19000', [
            'User port (--port): serves POST /, what the user endpoint reaches.',
            'Default: the lowest free port from 19000. The node also takes port + 1000 on loopback.',
        ]),
        stringLine('peerPort', e.peerPort ?? d.peerPort ?? '19001', [
            'Peer port (--peer-port): what the peer endpoint reaches. Must differ from port.',
        ]),
    ].join('\n');
}
