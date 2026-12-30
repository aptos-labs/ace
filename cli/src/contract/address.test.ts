// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import { AccountAddress } from '@aptos-labs/ts-sdk';

import { contractAddress } from './deploy.js';

describe('contract address', () => {
    it('is sha3_256(deployer ‖ seed ‖ 0xFF), the resource account address', () => {
        const deployer = AccountAddress.fromString('0x' + 'ab'.repeat(32));
        const preimage = Buffer.concat([Buffer.from('ab'.repeat(32), 'hex'), Buffer.from('v1.2.3'), Buffer.from([0xff])]);
        const expected = '0x' + createHash('sha3-256').update(preimage).digest('hex');
        assert.equal(contractAddress(deployer, 'v1.2.3'), expected);
        assert.notEqual(contractAddress(deployer, 'v1.2.4'), expected);
    });
});
