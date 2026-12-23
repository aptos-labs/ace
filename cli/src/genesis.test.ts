// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { genesisHandoff, parseCommittee, parseEpochDurationSecs } from './genesis.js';

const hexAddr = (k: number) => k.toString(16).padStart(64, '0');
const line = (k: number, endpoint = `http://n${k}:8080`) => `0x${hexAddr(k)} ${endpoint}`;

describe('genesis committee input', () => {
    it('parses "<address> <endpoint>" lines, skipping blanks and comments', () => {
        const members = parseCommittee(['# first committee', line(1), '', line(2), line(3), `${line(4)}  # me`].join('\n'));
        assert.deepEqual(members.map(m => m.addr), [1, 2, 3, 4].map(k => `0x${hexAddr(k)}`));
        assert.equal(members[3]!.endpoint, 'http://n4:8080');
    });

    it('needs 4..20 distinct nodes', () => {
        assert.throws(() => parseCommittee([1, 2, 3].map(k => line(k)).join('\n')), /4\.\.20 nodes; got 3/);
        const many = Array.from({ length: 21 }, (_, i) => line(i + 1)).join('\n');
        assert.throws(() => parseCommittee(many), /got 21/);
        assert.throws(() => parseCommittee([1, 2, 3, 1].map(k => line(k)).join('\n')), /listed twice/);
    });

    it('checks each line', () => {
        assert.throws(() => parseCommittee('0x1'), /line 1: expected "<account address> <endpoint>"/);
        assert.throws(() => parseCommittee('zz http://a'), /line 1: "zz" is not an account address/);
        assert.throws(() => parseCommittee('0x1 ftp://a'), /must start with http/);
        assert.throws(() => parseCommittee(`0x1 http://${'a'.repeat(250)}`), /257 bytes; at most 256/);
    });

    it('checks the epoch duration', () => {
        assert.equal(parseEpochDurationSecs(' 3600 '), 3600);
        assert.throws(() => parseEpochDurationSecs('29'), /≥ 30/);
        assert.throws(() => parseEpochDurationSecs('1h'), /must be an integer/);
    });
});

describe('genesis handoff', () => {
    it('is Handoff::V1 of epoch 0 with the committee and no keys or secrets', () => {
        const members = parseCommittee([1, 2, 3, 4].map(k => line(k, `http://n${k}`)).join('\n'));
        const bytes = genesisHandoff(members, 30, 5n);
        const endpoint = (k: number) => '0109' + Buffer.from(`http://n${k}`).toString('hex'); // some("http://n<k>")
        const expected = [
            '00', '0000000000000000', '0500000000000000', '80c3c90100000000', // variant, epoch, start, duration (30 s)
            '04', ...[1, 2, 3, 4].map(hexAddr),
            '04', ...[1, 2, 3, 4].map(endpoint),
            hexAddr(0), // no epoch change
            '04', '00', '00', '00', '00', // no epoch keys
            hexAddr(0), // no previous epoch change
            '00', // no secrets
        ].join('');
        assert.equal(Buffer.from(bytes).toString('hex'), expected);
    });
});
