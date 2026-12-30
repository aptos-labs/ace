// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type { GcpLaunch, GcpServices } from './gcp.js';
import { gcpDeployCmdMicroservices, maintainerArgs } from './gcp-script.js';

const SERVICES: GcpServices = {
    project: 'my-proj', region: 'us-central1',
    maintainerServiceName: 'ace-n1-maintainer', handlerServiceName: 'ace-n1-handler', handlerMaxInstances: 5,
};

const LAUNCH: GcpLaunch = {
    rpcUrl: 'https://api.testnet.aptoslabs.com/v1', aceAddr: '0xace', accountAddr: '0xa11ce',
    accountSk: 'ed25519-priv-0xsecret', rpcApiKey: 'aptoslabs_key',
    stateStore: 's3://bucket/n1?endpoint=https://storage.googleapis.com&region=auto',
    stateStoreS3: { accessKeyId: 'GOOGHMACID', secretAccessKey: 'hmacsecret' },
};

/** The `gcloud run deploy` command of `service`, flags joined. */
function deployOf(script: string, service: string): string {
    const start = script.indexOf(`gcloud run deploy ${service}`);
    assert.ok(start >= 0, `no deploy of ${service}`);
    return script.slice(start, script.indexOf('"\n', start) + 1);
}

describe('GCP Cloud Run microservices script', () => {
    const { display, run, env } = gcpDeployCmdMicroservices(SERVICES, 'aptoslabs/ace-node:1.0', LAUNCH);

    it('deploys the Handler, then works out both endpoints, then the Maintainer, then checks the peer endpoint', () => {
        const order = ['gcloud run deploy ace-n1-handler', 'USER_ENDPOINT=', 'PEER_ENDPOINT=', 'gcloud run deploy ace-n1-maintainer', '/healthz'];
        const at = order.map(s => display.indexOf(s));
        assert.ok(at.every(i => i >= 0), JSON.stringify(at));
        assert.deepEqual([...at].sort((a, b) => a - b), at);
        assert.match(display, /PEER_ENDPOINT="https:\/\/ace-n1-maintainer-\$\{PROJECT_NUMBER\}.us-central1.run.app"/);
        assert.match(display, /USER_ENDPOINT="\$\(gcloud run services describe ace-n1-handler .*value\(status.url\)'\)"/);
    });

    it('makes the Maintainer public, alone, and registering both endpoints', () => {
        const m = deployOf(display, 'ace-n1-maintainer');
        assert.match(m, /--allow-unauthenticated/);
        assert.match(m, /--min-instances 1 \\\n {2}--max-instances 1/);
        assert.match(m, /--mode=maintainer,.*--user-endpoint=\$\{USER_ENDPOINT\},--peer-endpoint=\$\{PEER_ENDPOINT\},--peer-port=8080"/);
        assert.doesNotMatch(display, /--ingress/);
    });

    it('scales the Handler, and gives both services the store through secrets', () => {
        const h = deployOf(display, 'ace-n1-handler');
        assert.match(h, /--max-instances 5/);
        assert.match(h, /--args "run,--mode=handler,--port=8080"/);
        for (const d of [h, deployOf(display, 'ace-n1-maintainer')]) {
            assert.match(d, /--set-secrets=ACE_CONFIG_JSON=ace-n1-maintainer-config:latest,AWS_ACCESS_KEY_ID=ace-n1-maintainer-aws-access-key-id:latest,AWS_SECRET_ACCESS_KEY=ace-n1-maintainer-aws-secret-access-key:latest/);
        }
    });

    it('never holds a secret value, and supplies them to auto-run only', () => {
        for (const secret of ['ed25519-priv-0xsecret', 'aptoslabs_key', 'hmacsecret', 'GOOGHMACID', 's3://bucket']) {
            assert.ok(!display.includes(secret), secret);
        }
        assert.equal(run, display);
        assert.deepEqual(JSON.parse(env.ACE_CONFIG_JSON!), {
            accountSk: 'ed25519-priv-0xsecret', stateStore: LAUNCH.stateStore, deploymentApiKey: 'aptoslabs_key',
        });
        assert.equal(env.AWS_SECRET_ACCESS_KEY, 'hmacsecret');
    });

    it('uses no VPC for public hosts, and private-ranges egress on both services for a private store', () => {
        assert.doesNotMatch(display, /--vpc-egress/);
        const priv = gcpDeployCmdMicroservices(SERVICES, 'aptoslabs/ace-node:1.0', { ...LAUNCH, stateStore: 'redis://10.0.0.3:6379/0', stateStoreS3: undefined });
        assert.equal(priv.display.match(/--vpc-egress=private-ranges-only/g)?.length, 2);
        assert.doesNotMatch(priv.display, /AWS_/);
    });

    it('keeps endpoints the operator gave', () => {
        const s = gcpDeployCmdMicroservices(SERVICES, 'gcr.io/p/ace:1', { ...LAUNCH, userEndpoint: 'https://ace.example.com', peerEndpoint: 'https://peer.example.com' });
        assert.match(s.display, /USER_ENDPOINT='https:\/\/ace.example.com'/);
        assert.match(s.display, /PEER_ENDPOINT='https:\/\/peer.example.com'/);
        assert.match(s.display, /--image gcr.io\/p\/ace:1 /);
        assert.match(display, /--image docker.io\/aptoslabs\/ace-node:1.0 /);
        assert.ok(!maintainerArgs(LAUNCH).some(a => a.includes('secret')));
    });
});
