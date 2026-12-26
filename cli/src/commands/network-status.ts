// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { loadConfig } from '../config.js';
import { NetworkClient } from '../network-client.js';
import { profileLabeler } from '../render/format.js';
import { renderNetworkState } from '../render/network-state.js';
import { resolveChainEndpoint } from '../resolve-profile.js';
import { runWatch } from '../watch.js';

export async function networkStatusCommand(opts: { profile?: string; account?: string; watch?: boolean }): Promise<void> {
    const render = async (): Promise<string> => {
        // Re-read the config each render so profile edits show up immediately.
        const { rpcUrl, aceAddr, rpcApiKey } = resolveChainEndpoint(opts.profile, opts.account);
        const client = new NetworkClient(rpcUrl, aceAddr, rpcApiKey);
        const view = await client.getStateView();
        const release = await client.getDeployedContractVersion(view.version.toStringLong());
        const label = profileLabeler(loadConfig().nodes, rpcUrl, client.coreAddr);
        return renderNetworkState(view, { rpcUrl, core: client.coreAddr, release, label });
    };
    if (opts.watch) {
        await runWatch(render, { refreshMs: 1000, showFooter: false });
    } else {
        console.log(await render());
    }
}
