// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** Checks of what a node is started with, before anything is deployed or started. */

import type { S3Credentials, TrackedNode } from '../config.js';
import { MAX_ENDPOINT_BYTES } from '../genesis.js';
import { checkoutReleaseMajor, missingImageError } from '../node-image.js';
import type { Scheme } from '../node-schemes/index.js';
import { localProfilePorts, monolithPortsError, profilePortsError } from './ports.js';
import { isSingleHostBackend, storeBackend, storeLocalDir } from './state-store.js';

/** The image, state store, endpoints and ports of a node. */
export interface RuntimeChoice {
    image?: string;
    stateStore?: string;
    stateStoreS3?: S3Credentials;
    userEndpoint?: string;
    peerEndpoint?: string;
    port?: string;
    peerPort?: string;
}

export function endpointError(label: string, url: string): string | undefined {
    if (!/^https?:\/\/[^\s"'$,]+$/.test(url)) return `${label} "${url}" must be an http:// or https:// URL without spaces, quotes, commas or $`;
    try { new URL(url); } catch { return `${label} "${url}" is not a valid URL`; }
    const bytes = new TextEncoder().encode(url).length;
    return bytes > MAX_ENDPOINT_BYTES ? `${label} is ${bytes} bytes; at most ${MAX_ENDPOINT_BYTES}` : undefined;
}

/** The same store, for stores on this machine compared by directory. */
function sameStore(a: string, b: string): boolean {
    try {
        const [da, db] = [storeLocalDir(a), storeLocalDir(b)];
        return da !== undefined && db !== undefined ? da === db : a.trim() === b.trim();
    } catch {
        return false;
    }
}

function storeErrors(scheme: Scheme, r: RuntimeChoice, others: TrackedNode[]): string[] {
    if (!r.stateStore) {
        return ['missing state store (--state-store): a node without one holds no secrets and takes no part in DKG/DKR'];
    }
    let backend;
    try { backend = storeBackend(r.stateStore); } catch (e) { return [(e as Error).message]; }
    const errors: string[] = [];
    if (scheme === 'gcp-cloudrun-microservices' && isSingleHostBackend(backend)) {
        errors.push(`a ${backend}:// state store serves processes on one host only, but the Handler and the Maintainer run on ` +
            'different machines: use redis://, postgres:// or s3://');
    }
    if (scheme === 'gcp-cloudrun-microservices' && backend === 's3' && !r.stateStoreS3) {
        errors.push('an s3:// state store on Cloud Run needs its credentials: pass --s3-access-key-id and --s3-secret-access-key');
    }
    if (scheme === 'docker-monolith' && isSingleHostBackend(backend) && !storeLocalDir(r.stateStore)!.startsWith('/')) {
        errors.push('a file:// or sqlite:// store of a Docker node must be an absolute path on this machine (it is mounted into the container)');
    }
    if (others.some(n => n.stateStore && sameStore(n.stateStore, r.stateStore!))) {
        errors.push('another node profile uses this state store: two nodes must never share one');
    }
    return errors;
}

function portErrors(r: RuntimeChoice, others: TrackedNode[]): string[] {
    const [port, peerPort] = [Number(r.port), Number(r.peerPort)];
    const mono = monolithPortsError(port, peerPort);
    if (mono) return [mono];
    const clash = profilePortsError([port, peerPort], localProfilePorts(others));
    return clash ? [clash] : [];
}

/**
 * Every problem with `r` for `scheme`; `others` are the other node profiles (stores and ports on
 * this machine must not be shared).
 */
export function runtimeErrors(scheme: Scheme, r: RuntimeChoice, others: TrackedNode[]): string[] {
    const errors = storeErrors(scheme, r, others);
    const needsImage = scheme === 'docker-monolith' || scheme === 'gcp-cloudrun-microservices';
    if (needsImage && !r.image) errors.unshift(missingImageError(checkoutReleaseMajor()));
    const needsEndpoints = scheme !== 'gcp-cloudrun-microservices';
    for (const [label, url] of [['user endpoint', r.userEndpoint], ['peer endpoint', r.peerEndpoint]] as const) {
        if (url) {
            const e = endpointError(label, url);
            if (e) errors.push(e);
        } else if (needsEndpoints) {
            errors.push(`missing ${label} (--${label.replace(' ', '-')})`);
        }
    }
    if (scheme === 'local-build-monolith' || scheme === 'docker-monolith') errors.push(...portErrors(r, others));
    return errors;
}

export function assertRuntime(scheme: Scheme, r: RuntimeChoice, others: TrackedNode[]): void {
    const errors = runtimeErrors(scheme, r, others);
    if (errors.length > 0) throw new Error(`Invalid node settings:\n  - ${errors.join('\n  - ')}`);
}
