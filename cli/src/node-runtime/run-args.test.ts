// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { dockerRunCmd } from './docker.js';
import { localBuildCmd, localRunArgs } from './local.js';
import { metadataRunCmd } from './metadata.js';
import type { NodeLaunch } from './run-args.js';

const SK = 'ed25519-priv-0xsecretkey';

const launch = (over: Partial<NodeLaunch> = {}): NodeLaunch => ({
    rpcUrl: 'http://127.0.0.1:8080/v1',
    aceAddr: '0xace',
    accountAddr: '0xa11ce',
    accountSk: SK,
    stateStore: 'file:///Users/me/.ace/state/node-1',
    userEndpoint: 'http://127.0.0.1:19000',
    peerEndpoint: 'http://127.0.0.1:19001',
    ...over,
});

describe('local build', () => {
    it('starts one process with the store, both endpoints and both ports', () => {
        assert.deepEqual(localRunArgs(launch(), '19000', '19001'), [
            'run',
            '--ace-deployment-api=http://127.0.0.1:8080/v1',
            '--ace-deployment-addr=0xace',
            '--account-addr=0xa11ce',
            `--account-sk=${SK}`,
            '--state-store=file:///Users/me/.ace/state/node-1',
            '--user-endpoint=http://127.0.0.1:19000',
            '--peer-endpoint=http://127.0.0.1:19001',
            '--port=19000',
            '--peer-port=19001',
        ]);
    });

    it("builds with the store backend's cargo feature", () => {
        assert.equal(localBuildCmd('/src/ace', 'file:///d'), 'cargo build --release -p network-node --manifest-path /src/ace/Cargo.toml');
        assert.match(localBuildCmd('/src/ace', 'sqlite:///d/ace.db'), / --features state-store-sqlite$/);
        assert.match(localBuildCmd('/src/my ace', 'redis://h/0'), /--manifest-path '\/src\/my ace\/Cargo.toml' --features state-store-redis$/);
    });
});

describe('docker', () => {
    it('publishes both ports and mounts a file store at its own path', () => {
        const cmd = dockerRunCmd('ace-node-1', 'aptoslabs/ace-node:1.0', '19000', '19001', launch({
            userEndpoint: 'http://127.0.0.1:19000', peerEndpoint: 'http://host.docker.internal:19001',
        }));
        assert.match(cmd, /^docker run -d --platform linux\/amd64 --restart unless-stopped/);
        assert.match(cmd, /--add-host=host.docker.internal:host-gateway/);
        assert.match(cmd, /-p 19000:19000 \\\n {2}-p 19001:19001/);
        assert.match(cmd, /-v \/Users\/me\/.ace\/state\/node-1:\/Users\/me\/.ace\/state\/node-1/);
        assert.match(cmd, /--peer-endpoint=http:\/\/host.docker.internal:19001/);
        assert.match(cmd, /--port=19000 \\\n {2}--peer-port=19001/);
        assert.doesNotMatch(cmd, /AWS_/);
    });

    it('passes s3 credentials through, mounts nothing, and keeps a local image on the host platform', () => {
        const cmd = dockerRunCmd('n', 'ace-node:dev', '19000', '19001', launch({ stateStore: 's3://b/n1?endpoint=https://storage.googleapis.com' }));
        assert.match(cmd, /-e AWS_ACCESS_KEY_ID \\\n {2}-e AWS_SECRET_ACCESS_KEY/);
        assert.doesNotMatch(cmd, / -v /);
        assert.doesNotMatch(cmd, /--platform/);
        assert.match(cmd, /'--state-store=s3:\/\/b\/n1\?endpoint=https:\/\/storage.googleapis.com'/);
    });
});

describe('metadata only', () => {
    it('prints a monolith command with both endpoints and no secret values', () => {
        const cmd = metadataRunCmd(launch({
            stateStore: 'postgres://ace:dbpass@db/ace', rpcApiKey: 'aptoslabs_key', userEndpoint: 'https://u.example.com',
            peerEndpoint: 'https://p.example.com',
        }));
        for (const secret of [SK, 'dbpass', 'aptoslabs_key']) assert.ok(!cmd.includes(secret), secret);
        assert.match(cmd, /ACE_ACCOUNT_SK, ACE_STATE_STORE, ACE_DEPLOYMENT_APIKEY/);
        assert.match(cmd, /--user-endpoint=https:\/\/u.example.com/);
        assert.match(cmd, /--peer-endpoint=https:\/\/p.example.com/);
        assert.match(cmd, /--port=8080 \\\n {2}--peer-port=8081/);
    });
});
