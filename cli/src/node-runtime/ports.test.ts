// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type { TrackedNode } from '../config.js';
import { allocatePorts, localProfilePorts, monolithPortsError, profilePortsError } from './ports.js';

const node = (local?: [string, string], docker?: [string, string]): TrackedNode => ({
    rpcUrl: 'http://127.0.0.1:8080/v1', aceAddr: '0x1', accountAddr: '0x2',
    ...(local ? { local: { repoPath: '/r', port: local[0], peerPort: local[1] } } : {}),
    ...(docker ? { docker: { containerName: 'c', port: docker[0], peerPort: docker[1] } } : {}),
});

const allFree = async () => true;

describe('port allocation', () => {
    it('picks the lowest two ports from 19000 on an empty machine', async () => {
        assert.deepEqual(await allocatePorts(2, [], allFree), [19000, 19001]);
    });

    it('skips the ports, and the admin ports, of other profiles', async () => {
        const others = localProfilePorts([node(['19000', '19001']), node(undefined, ['19002', '19003'])]);
        assert.deepEqual(others, [19000, 19001, 19002, 19003]);
        assert.deepEqual(await allocatePorts(2, others, allFree), [19004, 19005]);
    });

    it('skips ports that are busy, or whose admin port is busy', async () => {
        const busy = new Set([19000, 20001]);
        assert.deepEqual(await allocatePorts(2, [], async p => !busy.has(p)), [19002, 19003]);
    });

    it('lets several nodes on one machine never collide', async () => {
        const taken: number[] = [];
        for (let i = 0; i < 4; i++) taken.push(...await allocatePorts(2, taken, allFree));
        assert.equal(new Set(taken).size, 8);
        assert.equal(profilePortsError([taken[0]!], taken.slice(1)), undefined);
    });
});

describe('monolith ports', () => {
    it('rejects equal user and peer ports', () => {
        assert.match(monolithPortsError(19000, 19000)!, /must differ/);
    });

    it('rejects ports one admin offset apart, and out of range', () => {
        assert.match(monolithPortsError(19000, 20000)!, /collide/);
        assert.match(monolithPortsError(65000, 19000)!, /must be an integer/);
        assert.match(monolithPortsError(NaN, 19000)!, /must be an integer/);
        assert.equal(monolithPortsError(19000, 19001), undefined);
    });

    it("rejects another profile's ports", () => {
        assert.match(profilePortsError([19005, 19006], [19006])!, /port 19006 is already taken/);
        assert.match(profilePortsError([20005, 19006], [19005])!, /port 20005/);
    });
});
