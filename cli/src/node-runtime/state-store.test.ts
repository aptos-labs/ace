// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
    isSingleHostBackend, redactStoreUrl, storeBackend, storeFeature, storeHosts, storeLocalDir,
} from './state-store.js';

describe('state store URLs', () => {
    it('names the backend of every scheme the node accepts', () => {
        const cases: [string, string][] = [
            ['file:///var/lib/ace', 'file'],
            ['sqlite:///data/ace.db', 'sqlite'],
            ['redis://:pw@10.0.0.3:6379/0', 'redis'],
            ['rediss://cache.example.com:6380/1', 'redis'],
            ['postgres://ace:pw@db.internal:5432/ace?sslmode=require', 'postgres'],
            ['postgresql://ace@db/ace', 'postgres'],
            ['s3://bucket/node-1?endpoint=https://storage.googleapis.com&region=auto', 's3'],
        ];
        for (const [url, backend] of cases) assert.equal(storeBackend(url), backend, url);
    });

    it('rejects what the node would refuse', () => {
        assert.throws(() => storeBackend('not a url'), /invalid state store URL/);
        assert.throws(() => storeBackend('mysql://db/ace'), /unsupported state store scheme "mysql:\/\/"/);
        assert.throws(() => storeBackend('file://host/dir'), /must be absolute/);
        assert.throws(() => storeBackend('file:///'), /other than \//);
        assert.throws(() => storeBackend('sqlite://'), /needs a file path/);
        assert.throws(() => storeBackend('s3:///prefix'), /needs a bucket/);
        assert.throws(() => storeBackend('redis:///0'), /needs a host/);
    });

    it('knows which backends serve one host only, and their cargo features', () => {
        assert.deepEqual(['file', 'sqlite', 'redis', 'postgres', 's3'].map(b => isSingleHostBackend(b as never)), [true, true, false, false, false]);
        assert.equal(storeFeature('file'), undefined);
        assert.equal(storeFeature('sqlite'), 'state-store-sqlite');
        assert.equal(storeFeature('s3'), 'state-store-s3');
    });

    it('redacts passwords and queries', () => {
        assert.equal(redactStoreUrl('postgres://ace:secret@db:5432/ace?sslmode=require'), 'postgres://ace:***@db:5432/ace?…');
        assert.equal(redactStoreUrl('redis://:secret@10.0.0.3:6379/0'), 'redis://:***@10.0.0.3:6379/0');
        assert.equal(redactStoreUrl('file:///var/lib/ace'), 'file:///var/lib/ace');
        assert.doesNotMatch(redactStoreUrl('s3://b/p?endpoint=https://x&token=abc'), /abc/);
    });

    it('finds the local directory and the hosts of a store', () => {
        assert.equal(storeLocalDir('file:///Users/me/.ace/state/node-1/'), '/Users/me/.ace/state/node-1');
        assert.equal(storeLocalDir('sqlite:///data/ace.db'), '/data');
        assert.equal(storeLocalDir('redis://h:6379/0'), undefined);
        assert.deepEqual(storeHosts('s3://bucket/p?endpoint=http://10.1.2.3:9000'), ['bucket', '10.1.2.3']);
        assert.deepEqual(storeHosts('postgres://ace@db.internal/ace'), ['db.internal']);
    });
});
