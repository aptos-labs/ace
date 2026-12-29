// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

// The SDK's Aptos client names the network its fullnode URL belongs to and never
// Network.CUSTOM, so building it prints nothing; requests still go to the URL given.

import { AccountAddress, AptosApiType, Network } from "@aptos-labs/ts-sdk";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AceDeployment } from "../src";
import { createAptos } from "../src/_internal/common";

const CORE = AccountAddress.fromString("0x" + "ac".repeat(32));

describe("the SDK's Aptos client", () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });

    it.each([
        ["https://api.mainnet.aptoslabs.com/v1", Network.MAINNET],
        ["https://api.testnet.aptoslabs.com/v1", Network.TESTNET],
        ["https://api.devnet.aptoslabs.com/v1", Network.DEVNET],
        ["https://api.shelbynet.shelby.xyz/v1", Network.SHELBYNET],
        ["http://localhost:8080/v1", Network.LOCAL],
        ["http://127.0.0.1:8080/v1", Network.LOCAL],
        ["http://[::1]:8080/v1", Network.LOCAL],
        ["https://api.beta.shelby.xyz/v1", Network.DEVNET],
        ["http://10.128.0.7:8080/v1", Network.DEVNET],
        ["not a url", Network.DEVNET],
    ])("%s: network %s, that fullnode, nothing printed", (url, network) => {
        const printed = (["info", "log", "warn"] as const).map((level) => vi.spyOn(console, level));

        const { config } = createAptos(new AceDeployment({ apiEndpoint: url, contractAddr: CORE }));

        expect(config.network).toBe(network);
        expect(config.fullnode).toBe(url);
        expect(config.getRequestUrl(AptosApiType.FULLNODE)).toBe(url);
        for (const spy of printed) expect(spy).not.toHaveBeenCalled();
    });
});
