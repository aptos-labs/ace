// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { parsedFormFromOptions, schemeFromOptions } from './options.js';

const NET = { rpcUrl: 'http://127.0.0.1:8080/v1', aceAddr: '0xace' };

describe('node new flags', () => {
    it('refuses a GCP monolith and points to microservices', () => {
        assert.throws(() => schemeFromOptions({ platform: 'gcp', mode: 'monolith', yes: true }, false), /Cloud Run monolith is not supported.*microservices/s);
    });

    it('needs --yes or both endpoints on GCP, since only a deploy learns the Cloud Run URLs', () => {
        assert.throws(() => schemeFromOptions({ platform: 'gcp' }, false), /--user-endpoint/);
        assert.equal(schemeFromOptions({ platform: 'gcp', yes: true }, false), 'gcp-cloudrun-microservices');
        assert.equal(schemeFromOptions({ userEndpoint: 'https://u', peerEndpoint: 'https://p' }, false), 'gcp-cloudrun-microservices');
    });

    it('runs Docker and local nodes as a monolith only', () => {
        assert.equal(schemeFromOptions({ platform: 'local' }, true), 'local-build-monolith');
        assert.equal(schemeFromOptions({ platform: 'docker', mode: 'monolith' }, true), 'docker-monolith');
        assert.throws(() => schemeFromOptions({ platform: 'docker', mode: 'microservices' }, true), /monolith only/);
    });

    it('fills the form from the flags, over the allocated ports', () => {
        const form = parsedFormFromOptions(
            { platform: 'local', peerPort: '19011', stateStore: 'sqlite:///d/a.db', userEndpoint: 'http://10.0.0.5:19000' },
            'local-build-monolith', { repoPath: '/src/ace', port: '19000', peerPort: '19001', logMaxMb: 50 }, NET,
        );
        assert.equal(form.port, '19000');
        assert.equal(form.peerPort, '19011');
        assert.equal(form.stateStore, 'sqlite:///d/a.db');
        assert.equal(form.userEndpoint, 'http://10.0.0.5:19000');
        assert.equal(form.peerEndpoint, undefined);
    });
});
