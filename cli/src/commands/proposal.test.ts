// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { AccountAddress } from '@aptos-labs/ts-sdk';
import { networkView } from '@aptos-labs/ace-sdk';

import { generateTemplate, validateProposalToml } from './proposal.js';

const addr = (k: number) => AccountAddress.fromString('0x' + k.toString(16).padStart(64, '0'));
const hexAddr = (k: number) => k.toString(16).padStart(64, '0');
const CONTRACT = 0xbeef;
const SECRET = new networkView.Secret(addr(0xa1), addr(0xa0), 16n, 'pq');

function view(n = 4, secrets = [SECRET]): networkView.StateView {
    const nodes = Array.from({ length: n }, (_, i) => new networkView.NodeView(addr(i + 1), `http://n${i + 1}`, undefined));
    return new networkView.StateView(
        addr(CONTRACT), undefined, 7, 0n, 60_000_000n, nodes, secrets, undefined, undefined,
        nodes.map(() => undefined), undefined,
    );
}

function toml(lines: Record<string, string>): string {
    const base: Record<string, string> = {
        description: '"grow"',
        nodes: `[${[1, 2, 3, 4, 5].map(k => `"${addr(k).toStringLong()}"`).join(', ')}]`,
        epoch_duration_secs: '120',
        secrets_to_retain: `["${addr(0xa1).toStringLong()}"]`,
        new_secrets: '[{ primitive = 4, note = "app" }]',
    };
    return Object.entries({ ...base, ...lines }).filter(([, v]) => v !== '').map(([k, v]) => `${k} = ${v}`).join('\n');
}

describe('proposal TOML', () => {
    it('becomes the EpochSpec bytes network::new_proposal takes', () => {
        const draft = validateProposalToml(toml({}), view())!;
        const expected = [
            '00', hexAddr(CONTRACT),
            '05', ...[1, 2, 3, 4, 5].map(hexAddr),
            '7800000000000000',
            '01', hexAddr(0xa1),
            '01', '1000000000000000', '03', '617070',
        ].join('');
        assert.equal(Buffer.from(draft.spec.toBytes()).toString('hex'), expected);
        assert.equal(draft.description, 'grow');
        assert.equal(draft.targetEpoch, 7);
    });

    it('defaults the contract to the current one and accepts another', () => {
        assert.ok(validateProposalToml(toml({}), view())!.spec.version.equals(addr(CONTRACT)));
        const other = validateProposalToml(toml({ contract: `"${addr(0xc0de).toStringLong()}"` }), view())!;
        assert.ok(other.spec.version.equals(addr(0xc0de)));
        assert.throws(() => validateProposalToml(toml({ contract: '"0x0"' }), view()), /contract: must not be 0x0/);
        assert.throws(() => validateProposalToml(toml({ contract: '"zz"' }), view()), /contract: invalid address/);
    });

    it('fills the template\'s `contract` line with --next-contract', () => {
        const filled = (t: string) => t.replace('description = ""', 'description = "switch"');
        const stay = validateProposalToml(filled(generateTemplate(view())), view())!;
        assert.ok(stay.spec.version.equals(addr(CONTRACT)));
        const next = addr(0xc0de).toStringLong();
        const template = generateTemplate(view(), next);
        assert.match(template, new RegExp(`^contract = "${next}"$`, 'm'));
        assert.ok(validateProposalToml(filled(template), view())!.spec.version.equals(addr(0xc0de)));
    });

    it('has no `version` key: the contract is `contract`', () => {
        const old = toml({ version: `"${addr(0xc0de).toStringLong()}"` });
        assert.throws(() => validateProposalToml(old, view()), /version: unknown field \(expected description, contract, /);
    });

    it('rejects thresholds, micros and unknown fields', () => {
        assert.throws(() => validateProposalToml(toml({ threshold: '3' }), view()), /threshold: not an input/);
        assert.throws(() => validateProposalToml(toml({ epoch_duration_micros: '1' }), view()), /use epoch_duration_secs/);
        assert.throws(() => validateProposalToml(toml({ extra: '1' }), view()), /extra: unknown field/);
    });

    it('needs 4..20 distinct nodes', () => {
        const nodes = (ks: number[]) => `[${ks.map(k => `"${addr(k).toStringLong()}"`).join(', ')}]`;
        assert.throws(() => validateProposalToml(toml({ nodes: nodes([1, 2, 3]) }), view()), /4 to 20 nodes \(got 3\)/);
        const many = Array.from({ length: 21 }, (_, i) => i + 1);
        assert.throws(() => validateProposalToml(toml({ nodes: nodes(many) }), view()), /4 to 20 nodes \(got 21\)/);
        assert.throws(() => validateProposalToml(toml({ nodes: nodes([1, 2, 3, 3]) }), view()), /nodes: duplicate/);
    });

    it('checks the epoch duration and the description', () => {
        assert.throws(() => validateProposalToml(toml({ epoch_duration_secs: '29' }), view()), /at least 30/);
        assert.throws(() => validateProposalToml(toml({ epoch_duration_secs: '1.5' }), view()), /integer number of seconds/);
        assert.throws(() => validateProposalToml(toml({ description: '""' }), view()), /description: required/);
        assert.throws(() => validateProposalToml(toml({ description: `"${'x'.repeat(1025)}"` }), view()), /exceeds 1024 bytes/);
    });

    it('retains only current secrets, once each', () => {
        const unknown = `["${addr(0xa2).toStringLong()}"]`;
        assert.throws(() => validateProposalToml(toml({ secrets_to_retain: unknown }), view()), /not the keypair id of a current secret/);
        const twice = `["${addr(0xa1).toStringLong()}", "${addr(0xa1).toStringLong()}"]`;
        assert.throws(() => validateProposalToml(toml({ secrets_to_retain: twice }), view()), /secrets_to_retain: duplicate/);
        assert.equal(validateProposalToml(toml({ secrets_to_retain: '[]' }), view())!.spec.secretsToRetain.length, 0);
    });

    it('accepts only primitive 4 for new secrets', () => {
        const spec = validateProposalToml(toml({ new_secrets: '[4]' }), view())!.spec;
        assert.deepEqual(spec.newSecrets.map(r => [r.expectedUsage, r.note]), [[16n, '']]);
        assert.throws(() => validateProposalToml(toml({ new_secrets: '[1]' }), view()), /unsupported primitive 1/);
    });

    it('treats empty content as a cancel', () => {
        assert.equal(validateProposalToml('  \n', view()), null);
    });
});
