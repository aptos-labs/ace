// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { afterEach, describe, it, mock } from 'node:test';
import { AptosApiType, Network } from '@aptos-labs/ts-sdk';
import { buildAptos, inferNetwork, knownNetwork } from './network-client.js';

const URLS: [string, Network | undefined][] = [
    ['https://api.mainnet.aptoslabs.com/v1', Network.MAINNET],
    ['https://api.testnet.aptoslabs.com/v1', Network.TESTNET],
    ['https://api.devnet.aptoslabs.com/v1', Network.DEVNET],
    ['http://localhost:8080/v1', Network.LOCAL],
    ['http://127.0.0.1:8080/v1', Network.LOCAL],
    ['https://api.shelbynet.shelby.xyz/v1', Network.SHELBYNET],
    ['https://api.shelbynet.aptoslabs.com/v1', Network.SHELBYNET],
    ['https://api.beta.shelby.xyz/v1', undefined],
    ['http://10.128.0.7:8080/v1', undefined],
];

describe('the network of an RPC URL', () => {
    it('knownNetwork names the network the URL belongs to, or none', () => {
        for (const [url, network] of URLS) assert.equal(knownNetwork(url), network, url);
    });

    it('inferNetwork, what AptosConfig gets, is never CUSTOM', () => {
        for (const [url, network] of URLS) assert.equal(inferNetwork(url), network ?? Network.DEVNET, url);
    });
});

describe('buildAptos', () => {
    afterEach(() => mock.restoreAll());

    it('prints nothing and sends requests to the URL given, with or without a gas station', () => {
        const printed = (['info', 'log', 'warn'] as const).map(level => mock.method(console, level));
        for (const [url] of URLS) {
            for (const gasStationKey of [undefined, 'k']) {
                const { config } = buildAptos(url, undefined, gasStationKey);
                assert.equal(config.getRequestUrl(AptosApiType.FULLNODE), url);
            }
        }
        for (const spy of printed) assert.equal(spy.mock.callCount(), 0);
    });
});
