// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** The metadata-management-only scheme: the command an external runtime runs the node with. */

import { CLI } from '../cli-name.js';
import { monolithRunArgs, multiline, secretEnvNames, shellWord, type NodeLaunch } from './run-args.js';

export const METADATA_PORT = '8080';
export const METADATA_PEER_PORT = '8081';

/**
 * A monolith on ports 8080 (user) and 8081 (peer). Secret values are not printed: the node reads
 * them from its environment.
 */
export function metadataRunCmd(l: NodeLaunch): string {
    const args = monolithRunArgs(l, METADATA_PORT, METADATA_PEER_PORT, { includeSecrets: false });
    return [
        `# Set in the node's environment (values: \`${CLI} node status --reveal\`):`,
        `#   ${secretEnvNames(l).join(', ')}`,
        `# --port must be what the user endpoint reaches, --peer-port what the peer endpoint reaches.`,
        `# To scale request handling, run the same flags as --mode maintainer (peer port) plus`,
        `# --mode handler processes (--port, ACE_STATE_STORE) that open the same state store.`,
        multiline('network-node', args.map(shellWord)),
    ].join('\n');
}
