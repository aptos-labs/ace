// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { parsePackageMetadata, parsePublishPayload } from './payload.js';

/** `0x1::code::PackageMetadata` "PKE", immutable, modules `pke` and `keys`, one dep on 0x1. */
const METADATA = [
    '03', '504b45', // name "PKE"
    '02', // upgrade_policy
    '0000000000000000', // upgrade_number
    '02', '6162', // source_digest "ab"
    '02', '1f8b', // manifest bytes
    '02', // 2 modules
    '03', '706b65', '00', '00', '00', // "pke", no source, no source map, no extension
    '04', '6b657973', '01', 'aa', '00', '01', '01', '61', '01', 'bb', // "keys", extension Some(Any { "a", [bb] })
    '01', '00'.repeat(31) + '01', '0e', Buffer.from('AptosFramework').toString('hex'), // deps
    '00', // extension None
].join('');

describe('publish payload parsing', () => {
    it('reads the package name, policy and module names from PackageMetadata BCS', () => {
        assert.deepEqual(parsePackageMetadata(Buffer.from(METADATA, 'hex')), {
            name: 'PKE', upgradePolicy: 2, moduleNames: ['pke', 'keys'],
        });
        assert.throws(() => parsePackageMetadata(Buffer.from(METADATA + '00', 'hex')), /trailing bytes/);
    });

    it('pairs the metadata module names with the bytecode list', () => {
        const json = { function_id: '0x1::code::publish_package_txn', type_args: [],
            args: [{ type: 'hex', value: `0x${METADATA}` }, { type: 'hex', value: ['0xA11CE5', '0xb0b'] }] };
        assert.deepEqual(parsePublishPayload(json), {
            name: 'PKE', upgradePolicy: 2,
            modules: [{ name: 'pke', bytecode: 'a11ce5' }, { name: 'keys', bytecode: 'b0b' }],
        });
    });

    it('rejects other functions and mismatched module counts', () => {
        const args = [{ value: `0x${METADATA}` }, { value: ['0x01'] }];
        assert.throws(() => parsePublishPayload({ function_id: '0x1::code::publish_package_txn', args }), /2 module names but 1 modules/);
        assert.throws(() => parsePublishPayload({ function_id: '0x1::other::f', args }), /expected 0x1::code::publish_package_txn/);
    });
});
