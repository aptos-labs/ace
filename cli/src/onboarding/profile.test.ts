// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';

// The profile lives under $HOME/.ace: point HOME at a scratch directory before anything reads it.
const HOME = mkdtempSync(join(tmpdir(), 'ace-profile-test-'));
process.env.HOME = HOME;
const { loadConfig, saveConfig } = await import('../config.js');
const { generateTemplate } = await import('../node-schemes/templates.js');
const { parseTemplate } = await import('../node-schemes/parse.js');
const { nodeFromForm } = await import('./profile.js');

const NET = { rpcUrl: 'http://127.0.0.1:8080/v1', aceAddr: '0xace' };
const PROFILE = { accountAddr: '0xa11ce0000000', accountSk: 'ed25519-priv-0xsecret' };
const IDENTITY = { identity: { accountAddr: PROFILE.accountAddr }, blob: NET };

describe('node profile', () => {
    it('a local node left at its defaults gets its own store and endpoints on its ports', () => {
        const form = parseTemplate('local-build-monolith', generateTemplate('local-build-monolith', {
            ...IDENTITY, defaults: { repoPath: '/src/ace', port: '19004', peerPort: '19005', logMaxMb: 50 },
        }));
        const node = nodeFromForm('local-build-monolith', { ...form, alias: 'node-3' }, NET, PROFILE);
        assert.equal(node.stateStore, `file://${HOME}/.ace/state/node-3`);
        assert.equal(node.userEndpoint, 'http://127.0.0.1:19004');
        assert.equal(node.peerEndpoint, 'http://127.0.0.1:19005');
        assert.deepEqual(node.local, { repoPath: '/src/ace', port: '19004', peerPort: '19005', logMaxMb: 50 });
    });

    it('a docker node advertises its peer endpoint where the other containers reach it', () => {
        const form = { image: 'ace-node:dev', containerName: 'c', port: '19000', peerPort: '19001' };
        const node = nodeFromForm('docker-monolith', form, NET, PROFILE);
        assert.equal(node.peerEndpoint, 'http://host.docker.internal:19001');
        assert.equal(node.userEndpoint, 'http://127.0.0.1:19000');
    });

    it('a Docker form without an image of this release leaves it empty and refuses it with how to build one', () => {
        const template = generateTemplate('docker-monolith', {
            ...IDENTITY, defaults: { image: undefined, containerName: 'c', port: '19000', peerPort: '19001' },
        });
        assert.match(template, /^image\s+= ""$/m);
        assert.match(template, /No published aptoslabs\/ace-node image of release \d+\.x was found/);
        assert.match(template, /^# docker build -f worker-components\/network-node\/Dockerfile \\$/m);
        assert.throws(() => parseTemplate('docker-monolith', template), /^Error: missing image \(--image\): .*NETWORK_NODE_FEATURES=state-store-all/);
        const set = template.replace(/^image\s+= ""$/m, 'image = "ace-node:dev"');
        assert.equal(parseTemplate('docker-monolith', set).image, 'ace-node:dev');
    });

    it('a GCP form round-trips through its template with the store, its credentials and both endpoints', () => {
        const existing = {
            alias: 'gcp-1', image: 'aptoslabs/ace-node:1.0', project: 'p', region: 'us-central1',
            maintainerServiceName: 'm', handlerServiceName: 'h', handlerMaxInstances: 4,
            stateStore: 's3://b/n1?endpoint=https://storage.googleapis.com&region=auto',
            s3AccessKeyId: 'GOOGID', s3SecretAccessKey: 'hmac', userEndpoint: 'https://u.example.com', peerEndpoint: 'https://p.example.com',
        };
        const form = parseTemplate('gcp-cloudrun-microservices', generateTemplate('gcp-cloudrun-microservices', { ...IDENTITY, defaults: {}, existing }));
        assert.deepEqual(form, existing);
        const node = nodeFromForm('gcp-cloudrun-microservices', form, NET, PROFILE);
        assert.deepEqual(node.stateStoreS3, { accessKeyId: 'GOOGID', secretAccessKey: 'hmac' });
        assert.equal(node.mode, 'microservices');
    });

    it('saves and loads the store, its credentials and both endpoints', () => {
        const node = nodeFromForm('gcp-cloudrun-microservices', {
            image: 'i', project: 'p', region: 'r', maintainerServiceName: 'm', handlerServiceName: 'h', handlerMaxInstances: 2,
            stateStore: 'redis://10.0.0.3:6379/0', userEndpoint: 'https://u', peerEndpoint: 'https://p',
        }, NET, PROFILE);
        saveConfig({ nodes: { k: node }, deployments: {} });
        assert.deepEqual(loadConfig().nodes.k, JSON.parse(JSON.stringify(node)));
    });

    it("migrates an old profile's endpoint to its user endpoint", () => {
        const old = {
            networks: { n: { rpcUrl: 'r', aceAddr: '0xace' } },
            nodes: { k: { networkKey: 'n', accountAddr: '0x1', endpoint: 'https://old.example.com' } },
        };
        writeFileSync(join(HOME, '.ace', 'config.json'), JSON.stringify(old));
        assert.equal(loadConfig().nodes.k?.userEndpoint, 'https://old.example.com');
    });
});
