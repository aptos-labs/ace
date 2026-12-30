// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Ports of nodes that run on this machine (local build, Docker). Every public port `p` of a node
 * also takes `p + ADMIN_PORT_OFFSET` on loopback for its admin status server
 * (`worker-components/network-node/src/capacity.rs`).
 */

import { createServer } from 'net';

import type { TrackedNode } from '../config.js';

export const ADMIN_PORT_OFFSET = 1000;
export const FIRST_LOCAL_PORT = 19000;

/** The ports a node takes: each public port and its admin port. */
export function portsTakenBy(ports: number[]): number[] {
    return ports.flatMap(p => [p, p + ADMIN_PORT_OFFSET]);
}

/** Public ports of the profiles that run on this machine. */
export function localProfilePorts(nodes: TrackedNode[]): number[] {
    return nodes.flatMap(n => [n.local?.port, n.local?.peerPort, n.docker?.port, n.docker?.peerPort])
        .filter((p): p is string => p !== undefined)
        .map(Number);
}

/** Whether `port` can be bound on all interfaces right now. */
export function portIsFree(port: number): Promise<boolean> {
    return new Promise(resolve => {
        const server = createServer();
        server.once('error', () => resolve(false));
        server.listen({ port, host: '0.0.0.0', exclusive: true }, () => server.close(() => resolve(true)));
    });
}

/**
 * `count` distinct ports, lowest first from `FIRST_LOCAL_PORT`: neither a port nor its admin port
 * is taken by another profile, and both are free.
 */
export async function allocatePorts(
    count: number,
    otherProfilesPorts: number[],
    isFree: (port: number) => Promise<boolean> = portIsFree,
): Promise<number[]> {
    const taken = new Set(portsTakenBy(otherProfilesPorts));
    const picked: number[] = [];
    for (let p = FIRST_LOCAL_PORT; picked.length < count; p++) {
        if (p + ADMIN_PORT_OFFSET > 65535) throw new Error('no free port pair found');
        if (taken.has(p) || taken.has(p + ADMIN_PORT_OFFSET)) continue;
        if (!(await isFree(p)) || !(await isFree(p + ADMIN_PORT_OFFSET))) continue;
        picked.push(p);
        for (const t of portsTakenBy([p])) taken.add(t);
    }
    return picked;
}

/** Why a monolith's user and peer ports cannot be used together, or undefined. */
export function monolithPortsError(port: number, peerPort: number): string | undefined {
    for (const [name, p] of [['port', port], ['peer port', peerPort]] as const) {
        if (!Number.isInteger(p) || p < 1 || p + ADMIN_PORT_OFFSET > 65535) {
            return `${name} ${p} must be an integer in 1..${65535 - ADMIN_PORT_OFFSET} (the node also takes port + ${ADMIN_PORT_OFFSET})`;
        }
    }
    if (port === peerPort) return `the user port and the peer port must differ (both ${port})`;
    if (Math.abs(port - peerPort) === ADMIN_PORT_OFFSET) {
        return `ports ${port} and ${peerPort} collide: the node also takes each port + ${ADMIN_PORT_OFFSET} for its admin status`;
    }
    return undefined;
}

/** Why `ports` collide with another profile's on this machine, or undefined. */
export function profilePortsError(ports: number[], otherProfilesPorts: number[]): string | undefined {
    const taken = new Set(portsTakenBy(otherProfilesPorts));
    const clash = portsTakenBy(ports).find(p => taken.has(p));
    return clash === undefined ? undefined : `port ${clash} is already taken by another node profile on this machine`;
}
