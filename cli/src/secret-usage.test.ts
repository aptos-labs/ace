// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { faultBound, parseSecretRequestSpec, proposalQuorum, secretThreshold, usageLabel } from './secret-usage.js';

describe('committee arithmetic', () => {
    it('derives f, the proposal quorum n - f and the secret threshold f + 1 from n', () => {
        const rows = [4, 5, 7, 10, 20].map(n => [n, faultBound(n), proposalQuorum(n), secretThreshold(n).t]);
        assert.deepEqual(rows, [[4, 1, 3, 2], [5, 1, 4, 2], [7, 2, 5, 3], [10, 3, 7, 4], [20, 6, 14, 7]]);
        assert.deepEqual(secretThreshold(7), { t: 3, f: 2 });
    });
});

describe('secret requests', () => {
    it('primitive 4 is the post-quantum PRF, usage 16', () => {
        assert.equal(parseSecretRequestSpec(4, 'new_secrets[0]').expectedUsage, 16n);
        assert.equal(parseSecretRequestSpec({ primitives: [4], note: 'n' }, 'f').note, 'n');
        assert.match(usageLabel(16n), /Pilvi dPRF.*post-quantum/);
    });

    it('rejects other primitives, duplicates and bad shapes', () => {
        assert.throws(() => parseSecretRequestSpec(2, 'f'), /unsupported primitive 2/);
        assert.throws(() => parseSecretRequestSpec([4, 4], 'f'), /duplicate primitive/);
        assert.throws(() => parseSecretRequestSpec({ primitive: 4, extra: 1 }, 'f'), /unknown field "extra"/);
        assert.throws(() => parseSecretRequestSpec('4', 'f'), /expected a primitive id/);
    });

    it('labels unknown usage bits', () => {
        assert.match(usageLabel(16n | 1n), /unknown usage bits 1/);
        assert.equal(usageLabel(0n), 'no usage');
    });
});
