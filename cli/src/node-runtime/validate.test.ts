// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type { TrackedNode } from '../config.js';
import { endpointError, runtimeErrors, type RuntimeChoice } from './validate.js';

const LOCAL: RuntimeChoice = {
    stateStore: 'file:///home/op/.ace/state/node-1',
    userEndpoint: 'http://127.0.0.1:19000', peerEndpoint: 'http://127.0.0.1:19001',
    port: '19000', peerPort: '19001',
};

const IMAGE = { image: 'aptoslabs/ace-node:6.0.0' };

const other = (over: Partial<TrackedNode>): TrackedNode => ({ rpcUrl: 'r', aceAddr: '0x1', accountAddr: '0x2', ...over });

describe('runtime validation', () => {
    it('accepts a local node with its own store, endpoints and ports', () => {
        assert.deepEqual(runtimeErrors('local-build-monolith', LOCAL, []), []);
    });

    it('rejects a missing state store for every scheme', () => {
        for (const scheme of ['local-build-monolith', 'docker-monolith', 'gcp-cloudrun-microservices', 'metadata-management-only'] as const) {
            const errors = runtimeErrors(scheme, { ...LOCAL, stateStore: undefined }, []);
            assert.ok(errors.some(e => /missing state store/.test(e)), scheme);
        }
    });

    it('rejects one-host stores on Cloud Run, and s3 without credentials', () => {
        for (const store of ['file:///data/ace', 'sqlite:///data/ace.db']) {
            assert.match(runtimeErrors('gcp-cloudrun-microservices', { stateStore: store }, []).join(), /one host only/);
        }
        assert.match(runtimeErrors('gcp-cloudrun-microservices', { stateStore: 's3://b/p' }, []).join(), /needs its credentials/);
        const s3 = { accessKeyId: 'a', secretAccessKey: 'b' };
        assert.deepEqual(runtimeErrors('gcp-cloudrun-microservices', { ...IMAGE, stateStore: 's3://b/p', stateStoreS3: s3 }, []), []);
        assert.deepEqual(runtimeErrors('gcp-cloudrun-microservices', { ...IMAGE, stateStore: 'redis://10.0.0.3/0' }, []), []);
    });

    it('rejects equal user and peer ports, and ports or stores of another profile', () => {
        assert.match(runtimeErrors('local-build-monolith', { ...LOCAL, peerPort: '19000' }, []).join(), /must differ/);
        assert.match(runtimeErrors('docker-monolith', LOCAL, [other({ docker: { containerName: 'c', port: '19001', peerPort: '19002' } })]).join(), /already taken/);
        const sameDir = other({ stateStore: 'file:///home/op/.ace/state/node-1/' });
        assert.match(runtimeErrors('local-build-monolith', LOCAL, [sameDir]).join(), /never share one/);
    });

    it('requires both endpoints except on Cloud Run, where they default to the service URLs', () => {
        const noEndpoints = { ...LOCAL, userEndpoint: undefined, peerEndpoint: undefined };
        assert.deepEqual(runtimeErrors('metadata-management-only', noEndpoints, []), ['missing user endpoint (--user-endpoint)', 'missing peer endpoint (--peer-endpoint)']);
        assert.deepEqual(runtimeErrors('gcp-cloudrun-microservices', { ...IMAGE, stateStore: 'redis://h/0' }, []), []);
    });

    it('requires an image for Docker and Cloud Run, and says how to build one', () => {
        const docker = runtimeErrors('docker-monolith', LOCAL, []);
        assert.equal(docker.length, 1);
        assert.match(docker[0]!, /^missing image \(--image\): .*docker build -f worker-components\/network-node\/Dockerfile/);
        assert.match(runtimeErrors('gcp-cloudrun-microservices', { stateStore: 'redis://h/0' }, []).join(), /^missing image/);
        assert.deepEqual(runtimeErrors('docker-monolith', { ...LOCAL, ...IMAGE }, []), []);
        assert.deepEqual(runtimeErrors('local-build-monolith', LOCAL, []), []);
    });

    it('rejects endpoints the node or the deploy script would mangle', () => {
        assert.equal(endpointError('user endpoint', 'https://ace.example.com:8443/x'), undefined);
        for (const bad of ['ftp://h', 'http://a,b', 'http://h/$X', 'http://h /x', 'example.com']) {
            assert.ok(endpointError('user endpoint', bad), bad);
        }
        assert.match(endpointError('peer endpoint', `https://${'a'.repeat(300)}.com`)!, /bytes; at most/);
    });
});
