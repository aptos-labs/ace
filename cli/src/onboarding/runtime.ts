// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** Starting the runtime of a new node, per scheme. */

import type { TrackedNode } from '../config.js';
import { isLocalNodeAlive } from '../local-process.js';
import type { Scheme } from '../node-schemes/index.js';
import { gcpEndpoints, warnIfUnreachable } from './endpoints.js';
import { deployGcp, printMetadataRunCmd, startDocker, startLocal, type RunPolicy } from './start.js';

/** Wait until the local node's peer endpoint answers; warn if it does not, or if the process ended. */
async function awaitLocalNode(node: TrackedNode, pid: number, logFile: string): Promise<void> {
    process.stderr.write('  Waiting for the peer endpoint to answer...');
    for (let i = 0; i < 60; i++) {
        if (!isLocalNodeAlive(pid)) {
            process.stderr.write(' ✗\n');
            console.log(`  ⚠ The node exited; see ${logFile}. Fix the cause, then \`node edit\` restarts it.`);
            return;
        }
        try {
            if ((await fetch(`${node.peerEndpoint}/healthz`, { signal: AbortSignal.timeout(1000) })).ok) {
                process.stderr.write(' ✓\n');
                return;
            }
        } catch { /* not up yet */ }
        await new Promise(r => setTimeout(r, 1000));
    }
    process.stderr.write(' ✗\n');
    console.log(`  ⚠ ${node.peerEndpoint}/healthz did not answer within a minute; see ${logFile}.`);
}

/** Start (local), offer to start (Docker), deploy (GCP), or print how to run (metadata only). Updates `node`. */
export async function startRuntime(scheme: Scheme, nodeKey: string, node: TrackedNode, p: RunPolicy): Promise<void> {
    switch (scheme) {
        case 'local-build-monolith': {
            const { pid, logFile } = await startLocal(nodeKey, node);
            node.local = { ...node.local!, pid, logFile };
            return awaitLocalNode(node, pid, logFile);
        }
        case 'docker-monolith':
            if (await startDocker(node, p)) await warnIfUnreachable('peer endpoint', `http://127.0.0.1:${node.docker!.peerPort}/healthz`);
            return;
        case 'gcp-cloudrun-microservices': {
            const ran = await deployGcp(node, p);
            const { user, peer } = await gcpEndpoints(node.gcp!, { user: node.userEndpoint, peer: node.peerEndpoint }, ran, p.nonInteractive);
            node.userEndpoint = user;
            node.peerEndpoint = peer;
            return;
        }
        case 'metadata-management-only':
            return printMetadataRunCmd(node);
    }
}
