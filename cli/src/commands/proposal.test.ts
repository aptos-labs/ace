// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { AccountAddress } from '@aptos-labs/ts-sdk';
import { network as aceNetwork } from '@aptos-labs/ace-sdk';
import { validateProposalToml } from './proposal.js';
import { parseSecretRequestSpec, pqThreshold, usageLabel } from '../secret-usage.js';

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

function toml(args: { nodes: number; threshold: number; retain?: AccountAddress[]; newSecrets?: string }): string {
    return [
        'description = "test"',
        `nodes = [${Array.from({ length: args.nodes }, (_, i) => `"${addr(i + 1).toStringLong()}"`).join(', ')}]`,
        `threshold = ${args.threshold}`,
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
        const p = validateProposalToml(toml({ nodes: 4, threshold: 3, newSecrets: '[4]' }), state());
        assert.equal(p!.newSecrets[0]!.expectedUsage, 16n);
        assert.throws(
            () => validateProposalToml(toml({ nodes: 3, threshold: 2, newSecrets: '[4]' }), state([], 3)),
            /requests a post-quantum secret.*4 to 20 nodes \(got 3\)/,
        );
        assert.throws(
            () => validateProposalToml(toml({ nodes: 21, threshold: 11, newSecrets: '[{ primitive = 4, note = "pq" }]' }), state()),
            /4 to 20 nodes \(got 21\)/,
        );
    });

    it('retaining a PQ secret needs 4 <= n <= 20; dropping it lifts the bound', () => {
        const s = state([pqSecret, blsSecret]);
        assert.throws(
            () => validateProposalToml(toml({ nodes: 3, threshold: 2, retain: [pqSecret.currentSession] }), s),
            /retains a post-quantum secret/,
        );
        const p = validateProposalToml(toml({ nodes: 3, threshold: 2, retain: [blsSecret.currentSession] }), s);
        assert.equal(p!.nodes.length, 3);
    });

    it('the BLS threshold rule (2t > n) still applies alongside PQ secrets', () => {
        assert.throws(
            () => validateProposalToml(toml({ nodes: 5, threshold: 2, newSecrets: '[4]' }), state()),
            /2\*threshold > 5/,
        );
        const p = validateProposalToml(toml({ nodes: 5, threshold: 3, newSecrets: '[4]' }), state());
        assert.equal(p!.threshold, 3);
    });
});

describe('epoch proposal upgrades', () => {
    it('keeps stable secret IDs and the approved order of staged package references', () => {
        const uploader = addr(10).toStringLong();
        const first = "0x" + "12".repeat(32);
        const second = "0x" + "34".repeat(32);
        const content = toml({ nodes: 4, threshold: 3, retain: [pqSecret.keypairId] }) + `
packages_to_publish = [{ uploader = "${uploader}", digest = "${first}" }, { uploader = "${uploader}", digest = "${second}" }]
publish_before_micros = 200000000
features_to_activate = [7]
`;
        const proposal = validateProposalToml(content, state([pqSecret], 4));
        assert.deepEqual(proposal?.upgrade, {
            packages: [{ uploader, digest: first }, { uploader, digest: second }],
            publishBefore: 200_000_000n,
            features: [7n],
        });
        assert.equal(proposal?.secretsToRetain[0]?.toStringLong(), pqSecret.keypairId.toStringLong());
    });
});
