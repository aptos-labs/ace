// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * State-store URLs (`--state-store`), checked the way `network-node` parses them
 * (`worker-components/state-store/src/url_spec.rs`), plus what the CLI needs to know about each
 * backend: whether it serves processes on several hosts, and the cargo feature it needs.
 */

import { existsSync } from 'fs';
import { homedir } from 'os';
import * as path from 'path';

export type StoreBackend = 'file' | 'sqlite' | 'redis' | 'postgres' | 's3';

const BACKENDS: Record<string, StoreBackend> = {
    file: 'file', sqlite: 'sqlite', redis: 'redis', rediss: 'redis', postgres: 'postgres', postgresql: 'postgres', s3: 's3',
};

const FEATURES: Record<StoreBackend, string | undefined> = {
    file: undefined, sqlite: 'state-store-sqlite', redis: 'state-store-redis', postgres: 'state-store-postgres', s3: 'state-store-s3',
};

function parseUrl(raw: string): URL {
    try {
        return new URL(raw.trim());
    } catch {
        throw new Error(`invalid state store URL "${redactStoreUrl(raw)}"`);
    }
}

/** The backend a state-store URL names. Throws on anything `network-node` would refuse. */
export function storeBackend(raw: string): StoreBackend {
    const url = parseUrl(raw);
    const backend = BACKENDS[url.protocol.replace(/:$/, '')];
    if (!backend) {
        throw new Error(`unsupported state store scheme "${url.protocol}//" (expected file, sqlite, redis, rediss, postgres, postgresql or s3)`);
    }
    const why = shapeError(backend, url, raw.trim());
    if (why) throw new Error(why);
    return backend;
}

function shapeError(backend: StoreBackend, url: URL, raw: string): string | undefined {
    if (backend === 'file') {
        if (url.hostname && url.hostname !== 'localhost') return 'a file:// state store must be absolute: file:///path';
        if (decodeURIComponent(url.pathname).replace(/\/+$/, '') === '') return 'a file:// state store must name a directory other than /';
    }
    if (backend === 'sqlite' && !raw.slice('sqlite://'.length).split(/[?#]/)[0]) {
        return 'a sqlite:// state store needs a file path, e.g. sqlite:///data/ace.db';
    }
    if (backend === 's3' && !url.hostname) return 'an s3:// state store needs a bucket: s3://BUCKET[/PREFIX][?endpoint=…]';
    if ((backend === 'redis' || backend === 'postgres') && !url.hostname) return `a ${backend}:// state store needs a host`;
    return undefined;
}

/** `file://` and `sqlite://` serve processes on one host only. */
export function isSingleHostBackend(backend: StoreBackend): boolean {
    return backend === 'file' || backend === 'sqlite';
}

/** The `network-node` cargo feature a backend needs (`file://` is always compiled in). */
export function storeFeature(backend: StoreBackend): string | undefined {
    return FEATURES[backend];
}

/** The local directory a `file://` store lives in, or the one holding a `sqlite://` file. */
export function storeLocalDir(raw: string): string | undefined {
    const backend = storeBackend(raw);
    if (backend === 'file') return decodeURIComponent(parseUrl(raw).pathname).replace(/\/+$/, '');
    if (backend === 'sqlite') return path.dirname(raw.trim().slice('sqlite://'.length).split(/[?#]/)[0]!);
    return undefined;
}

/** The URL with its password replaced by `***` and its query by `…`, as the node logs it. */
export function redactStoreUrl(raw: string): string {
    let url: URL;
    try {
        url = new URL(raw.trim());
    } catch {
        return '(unparsable URL)';
    }
    if (url.password) url.password = '***';
    const hadQuery = url.search !== '';
    url.search = '';
    url.hash = '';
    return hadQuery ? `${url.toString()}?…` : url.toString();
}

/** Hosts a store is reached at: the URL's own, and an `s3://` store's `endpoint`. */
export function storeHosts(raw: string): string[] {
    const url = parseUrl(raw);
    const endpoint = url.protocol === 's3:' ? url.searchParams.get('endpoint') : null;
    const hosts = [url.hostname];
    if (endpoint) {
        try { hosts.push(new URL(endpoint).hostname); } catch { /* the node rejects it */ }
    }
    return hosts.filter(h => h.length > 0);
}

/**
 * A fresh directory under `~/.ace/state` for a node's `file://` store: named after the alias (or
 * the account), with the account appended when that name is taken.
 */
export function defaultLocalStateDir(alias: string | undefined, accountAddr: string): string {
    const root = path.join(homedir(), '.ace', 'state');
    const addr8 = accountAddr.replace(/^0x/i, '').slice(0, 8);
    const base = alias ? alias.replace(/[^a-zA-Z0-9_.-]/g, '-') : `node-${addr8}`;
    const first = path.join(root, base);
    return existsSync(first) ? `${first}-${addr8}` : first;
}

export function fileStoreUrl(dir: string): string {
    return `file://${dir}`;
}
