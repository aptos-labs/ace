// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { AccountAddress } from '@aptos-labs/ts-sdk';
import { network as aceNetwork } from '@aptos-labs/ace-sdk';
import { validateProposalToml } from './proposal.js';
import { serializeProposal } from '../network-client.js';
import { blsThreshold, parseSecretRequestSpec, pqThreshold, proposalQuorum, usageLabel } from '../secret-usage.js';

const addr = (k: number) => AccountAddress.fromString('0x' + k.toString(16).padStart(64, '0'));

function state(secrets: aceNetwork.SecretInfo[] = [], n = 4): aceNetwork.State {
    return new aceNetwork.State(
        1, 0n, 60_000_000n,
        Array.from({ length: n }, (_, i) => addr(i + 1)),
        3, secrets, [], null,
    );
}

const pqSecret = new aceNetwork.SecretInfo(addr(0xa1), addr(0xa0), aceNetwork.GROUP_SCHEME_NONE, 16n, 'pq');
const blsSecret = new aceNetwork.SecretInfo(addr(0xb1), addr(0xb0), 1, 2n, 'bls');

function toml(args: { nodes: number; threshold?: number; retain?: AccountAddress[]; newSecrets?: string }): string {
    return [
        'description = "test"',
        `nodes = [${Array.from({ length: args.nodes }, (_, i) => `"${addr(i + 1).toStringLong()}"`).join(', ')}]`,
        ...(args.threshold === undefined ? [] : [`threshold = ${args.threshold}`]),
        'epoch_duration_micros = 60000000',
        `secrets_to_retain = [${(args.retain ?? []).map(a => `"${a.toStringLong()}"`).join(', ')}]`,
        `new_secrets = ${args.newSecrets ?? '[]'}`,
    ].join('\n');
}

describe('post-quantum secrets in proposals', () => {
    it('primitive 4 is the PQ PRF with usage 16 and cannot share a request with BLS primitives', () => {
        const r = parseSecretRequestSpec(4, 'new_secrets[0]');
        assert.equal(r.expectedUsage, 16n);
        assert.match(usageLabel(16n), /Pilvi dPRF.*post-quantum/);
        assert.throws(() => parseSecretRequestSpec([1, 4], 'new_secrets[0]'), /multiple DKG groups/);
    });

    it('derives (t, f) from n', () => {
        assert.deepEqual(pqThreshold(4), { t: 2, f: 1 });
        assert.deepEqual(pqThreshold(5), { t: 2, f: 1 });
        assert.deepEqual(pqThreshold(7), { t: 3, f: 2 });
        assert.deepEqual(pqThreshold(20), { t: 7, f: 6 });
    });

    it('requesting a PQ secret needs 4 <= n <= 20', () => {
        const p = validateProposalToml(toml({ nodes: 4, newSecrets: '[4]' }), state());
        assert.equal(p!.newSecrets[0]!.expectedUsage, 16n);
        assert.throws(
            () => validateProposalToml(toml({ nodes: 3, newSecrets: '[4]' }), state([], 3)),
            /requests a post-quantum secret.*4 to 20 nodes \(got 3\)/,
        );
        assert.throws(
            () => validateProposalToml(toml({ nodes: 21, newSecrets: '[{ primitive = 4, note = "pq" }]' }), state()),
            /4 to 20 nodes \(got 21\)/,
        );
    });

    it('retaining a PQ secret needs 4 <= n <= 20; dropping it lifts the bound', () => {
        const s = state([pqSecret, blsSecret]);
        assert.throws(
            () => validateProposalToml(toml({ nodes: 3, retain: [pqSecret.currentSession] }), s),
            /retains a post-quantum secret/,
        );
        const p = validateProposalToml(toml({ nodes: 3, retain: [blsSecret.currentSession] }), s);
        assert.equal(p!.nodes.length, 3);
    });

});

describe('derived thresholds', () => {
    it('derives the BLS threshold floor(n/2) + 1 and the proposal quorum n - f', () => {
        // [n, n - f, floor(n/2) + 1]
        for (const [n, quorum, bls] of [[2, 2, 2], [3, 3, 2], [4, 3, 3], [5, 4, 3], [7, 5, 4], [20, 14, 11]]) {
            assert.equal(proposalQuorum(n!), quorum, `quorum n=${n}`);
            assert.equal(blsThreshold(n!), bls, `bls n=${n}`);
        }
    });

    it('rejects a threshold line and committees below 2 nodes', () => {
        assert.throws(
            () => validateProposalToml(toml({ nodes: 5, threshold: 3 }), state()),
            /threshold: not an input.*floor\(n\/2\) \+ 1 = 3 for n = 5/,
        );
        assert.throws(() => validateProposalToml(toml({ nodes: 1 }), state()), /at least 2 nodes \(got 1\)/);
    });

    it('serializes the v1 proposal bytes (no threshold field)', () => {
        const p = validateProposalToml(toml({ nodes: 2 }), state())!;
        const bytes = serializeProposal(p);
        // ULEB128(2) + 2 addresses, then epoch_duration_micros (u64 LE) right after.
        assert.equal(bytes[0], 2);
        const duration = Buffer.from(bytes.slice(65, 73)).readBigUInt64LE();
        assert.equal(duration, 60_000_000n);
        // secrets_to_retain [], new_secrets [], description "test", target_epoch 1.
        assert.deepEqual(bytes.slice(73), [0, 0, 4, ...Buffer.from('test'), 1, 0, 0, 0, 0, 0, 0, 0]);
    });
});
