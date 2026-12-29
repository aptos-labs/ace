// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type { BuiltPackage } from './payload.js';
import { checkAuthKey, checkRegistry, compareModules, vet, type RegistryPackage } from './vet.js';

const ZERO_KEY = '0x' + '0'.repeat(64);
const rebuilt: BuiltPackage[] = [
    { name: 'PKE', upgradePolicy: 2, modules: [{ name: 'pke', bytecode: 'a1b2' }] },
    { name: 'Network', upgradePolicy: 2, modules: [{ name: 'network', bytecode: 'c3' }, { name: 'handoff', bytecode: 'd4' }] },
];
const registry: RegistryPackage[] = [
    { name: 'PKE', upgradePolicy: 2, moduleNames: ['pke'] },
    { name: 'Network', upgradePolicy: 2, moduleNames: ['handoff', 'network'] },
];
const onChain = [{ name: 'network', bytecode: 'C3' }, { name: 'pke', bytecode: 'a1b2' }, { name: 'handoff', bytecode: 'd4' }];

describe('contract vetting', () => {
    it('passes an exact match with a zero key', () => {
        assert.deepEqual(vet({ authKey: ZERO_KEY, registry, onChainModules: onChain, rebuilt }), []);
    });

    it('requires a zero authentication key', () => {
        assert.deepEqual(checkAuthKey(ZERO_KEY), []);
        assert.match(checkAuthKey('0x' + '0'.repeat(63) + '1')[0]!, /not zero/);
        assert.match(checkAuthKey('0x00')[0]!, /not zero/);
    });

    it('requires exactly the rebuilt packages, immutable, with the same modules', () => {
        assert.deepEqual(checkRegistry(registry.slice(1), rebuilt), ['package PKE is not published']);
        const extra = [...registry, { name: 'Evil', upgradePolicy: 2, moduleNames: ['evil'] }];
        assert.deepEqual(checkRegistry(extra, rebuilt), ['unexpected package Evil']);
        const compatible = [{ ...registry[0]!, upgradePolicy: 1 }, registry[1]!];
        assert.match(checkRegistry(compatible, rebuilt)[0]!, /PKE has upgrade policy 1, not immutable/);
        const renamed = [registry[0]!, { ...registry[1]!, moduleNames: ['network'] }];
        assert.match(checkRegistry(renamed, rebuilt)[0]!, /Network lists modules \[network\]/);
    });

    it('requires byte-for-byte equal modules, none missing or extra', () => {
        const all = rebuilt.flatMap(p => p.modules);
        assert.deepEqual(compareModules([...onChain.slice(0, 2), { name: 'handoff', bytecode: 'd5' }], all),
            ['module handoff differs from the rebuilt bytecode']);
        assert.deepEqual(compareModules(onChain.slice(0, 2), all), ['module handoff is missing']);
        assert.deepEqual(compareModules([...onChain, { name: 'x', bytecode: '00' }], all), ['unexpected module x']);
        assert.deepEqual(compareModules([...onChain, onChain[0]!], all), ['the address lists a module name twice']);
    });

    it('fails when nothing was rebuilt', () => {
        assert.deepEqual(vet({ authKey: ZERO_KEY, registry: [], onChainModules: [], rebuilt: [] }), ['nothing was rebuilt to compare with']);
    });
});
