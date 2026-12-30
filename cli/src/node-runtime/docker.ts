// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** The Docker scheme: one `network-node` monolith container on this machine. */

import { monolithRunArgs, shellWord, type NodeLaunch } from './run-args.js';
import { storeBackend, storeLocalDir } from './state-store.js';

/** How a container reaches this machine (Docker Desktop; on Linux through `--add-host`). */
export const DOCKER_HOST_ALIAS = 'host.docker.internal';

/** `rpcUrl` as a container on this machine reaches it. */
export function dockerRpcUrl(rpcUrl: string): string {
    return rpcUrl.replace(/localhost/g, DOCKER_HOST_ALIAS).replace(/127\.0\.0\.1/g, DOCKER_HOST_ALIAS);
}

/** Published images are linux/amd64 only; a locally built image has the host's platform. */
function platformFlag(image: string): string[] {
    return /^(docker\.io\/)?aptoslabs\//.test(image) ? ['--platform linux/amd64'] : [];
}

/**
 * `docker run` of the node. Both ports are published at the same numbers. A `file://` or
 * `sqlite://` store is a directory of this machine, mounted at the same path. An `s3://` store's
 * credentials pass through from the environment `docker run` runs in.
 */
export function dockerRunCmd(containerName: string, image: string, port: string, peerPort: string, l: NodeLaunch): string {
    const dir = storeLocalDir(l.stateStore);
    const s3 = storeBackend(l.stateStore) === 's3';
    return [
        ['docker run -d', ...platformFlag(image), '--restart unless-stopped'].join(' '),
        `--name ${containerName}`,
        `--add-host=${DOCKER_HOST_ALIAS}:host-gateway`,
        `-p ${port}:${port}`,
        `-p ${peerPort}:${peerPort}`,
        ...(dir ? [`-v ${shellWord(`${dir}:${dir}`)}`] : []),
        ...(s3 ? ['-e AWS_ACCESS_KEY_ID', '-e AWS_SECRET_ACCESS_KEY', '-e AWS_SESSION_TOKEN'] : []),
        image,
        ...monolithRunArgs(l, port, peerPort).map(shellWord),
    ].join(' \\\n  ');
}
