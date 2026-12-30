// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import { homedir } from 'os';
import { join } from 'path';

const CONFIG_DIR  = join(homedir(), '.ace');
const CONFIG_PATH = join(CONFIG_DIR, 'config.json');

export type Platform = 'gcp' | 'docker' | 'local';

/**
 * Deployment mode:
 *   * `monolith`      — one process serves the user port and the peer port.
 *   * `microservices` — a Maintainer (public, min=max=1: the peer endpoint) and a Handler
 *                       (public, scales: the user endpoint) that open the same state store.
 *   * `metadata-management-only` — runtime is externally managed. The CLI
 *                       persists credentials/on-chain metadata only and does
 *                       not emit or run deployment commands.
 *
 * `docker` and `local` are always monolith; `gcp` is always microservices. Missing field
 * defaults to `monolith`.
 */
export type Mode = 'monolith' | 'microservices' | 'metadata-management-only';

export interface ChainRpcOverrides {
    aptosMainnetApi?:      string;
    aptosMainnetApikey?:   string;
    aptosTestnetApi?:      string;
    aptosTestnetApikey?:   string;
    aptosLocalnetApi?:     string;
    aptosLocalnetApikey?:  string;
    aptosShelbynetApi?:    string;
    aptosShelbynetApikey?: string;
    aptosShelbyPrivateBetaApi?:    string;
    aptosShelbyPrivateBetaApikey?: string;
}

/** Cloud Run microservices: a Maintainer (the peer endpoint) and a Handler (the user endpoint). */
export interface GcpConfig {
    project: string;
    region: string;
    /** Public Cloud Run service pinned at min=max=1: the peer endpoint. */
    maintainerServiceName: string;
    /** Public Cloud Run service that scales: the user endpoint. */
    handlerServiceName: string;
    /** Cloud Run autoscaling cap on the Handler. */
    handlerMaxInstances: number;
}

export interface DockerConfig {
    containerName: string;
    /** The user port (`--port`), published on the host at the same number. */
    port: string;
    /** The peer port (`--peer-port`), published on the host at the same number. */
    peerPort: string;
}

export interface LocalConfig {
    repoPath: string;
    /** The user port (`--port`). */
    port: string;
    /** The peer port (`--peer-port`). */
    peerPort: string;
    pid?: number;         // PID of the background process started by the CLI
    logFile?: string;     // Absolute path to the log file
    logMaxMb?: number;    // Max log file size in MB for logrotate config
}

/** Credentials for an `s3://` state store, given to the node as `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`. */
export interface S3Credentials {
    accessKeyId: string;
    secretAccessKey: string;
}

/**
 * An ACE deployment you operate. Created by `ace deployment new`; persists the operator key and
 * the RPC config.
 *
 * `aceAddr` is the deployment's core address: the core package is published at the operator's
 * account, so `aceAddr` and `adminAddress` are the same account. Every read goes through the
 * core (`core::current()` names the contract that runs the network).
 */
export interface TrackedDeployment {
    rpcUrl:            string;
    aceAddr:           string;
    adminAddress:      string;
    adminPrivateKey:   string;       // 0x-prefixed hex
    sharedNodeApiKey?: string;
    gasStationApiKey?: string;
    alias?:            string;
    /** One of `mainnet | testnet | devnet | localnet | shelbynet | shelby-private-beta | custom`. Tags the deployment for display. */
    network?:          string;
    /** Git tag (e.g. `v1.0.0`) at which the contracts were deployed; `deployment new` enforces strict tag+clean. */
    deployedAtTag?:    string;
    /** Commit SHA at which the contracts were deployed. */
    deployedAtCommit?: string;
    /** ISO timestamp of the deploy. */
    deployedAt?:       string;
}

/** A node you control or watch. Network connection info is embedded directly. */
export interface TrackedNode {
    // Network connection (formerly TrackedNetwork)
    rpcUrl:      string;       // host-facing URL (used by the CLI)
    nodeRpcUrl?: string;       // node-facing URL (used by the container; differs from rpcUrl on localnet+Docker)
    /** The deployment's core address. */
    aceAddr:    string;
    rpcApiKey?: string;
    // Node identity
    accountAddr:    string;
    accountSk?:     string;
    alias?:         string;
    /** Where clients send requests (`--user-endpoint`), registered in `worker_config`. */
    userEndpoint?:  string;
    /** Where the other nodes pull from (`--peer-endpoint`), registered in `worker_config`. */
    peerEndpoint?:  string;
    /** The state store URL every process of the node opens (`--state-store`). Secret: it may hold a password. */
    stateStore?:    string;
    /** Credentials of an `s3://` state store, for runtimes that get them from the profile (Cloud Run). Secret. */
    stateStoreS3?:  S3Credentials;
    image?:         string;
    platform?:      Platform;
    /** Deployment mode. Missing = `monolith` for backwards compat with older configs. */
    mode?:          Mode;
    gcp?:           GcpConfig;
    docker?:        DockerConfig;
    local?:         LocalConfig;
    gasStationKey?: string;
    chainRpc?:      ChainRpcOverrides;
}

/** Helper: read the mode of a tracked node, defaulting to `monolith`. */
export function nodeMode(n: Pick<TrackedNode, 'mode'>): Mode {
    return n.mode ?? 'monolith';
}

export interface Config {
    defaultNode?:        string;
    defaultDeployment?:  string;
    nodes:               Record<string, TrackedNode>;
    deployments:         Record<string, TrackedDeployment>;
}

export function deriveRpcLabel(rpcUrl: string): string {
    const url = rpcUrl.toLowerCase();
    if (url.includes('shelbynet')) return 'shelbynet';
    if (url.includes('shelby-private-beta')) return 'shelby-private-beta';
    if (url.includes('mainnet')) return 'mainnet';
    if (url.includes('testnet')) return 'testnet';
    if (url.includes('devnet'))  return 'devnet';
    try {
        const u = new URL(rpcUrl);
        const isLocal = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
        if (isLocal) {
            const port = u.port || '80';
            return port === '8080' ? 'localnet' : `localnet:${port}`;
        }
        return u.port ? `${u.hostname}:${u.port}` : u.hostname;
    } catch {
        return rpcUrl;
    }
}

export function makeNodeKey(rpcUrl: string, aceAddr: string, accountAddr: string): string {
    return `${deriveRpcLabel(rpcUrl)}/${aceAddr}/${accountAddr}`;
}

export function displayNode(key: string, node: TrackedNode): string {
    return node.alias ? `${key} (${node.alias})` : key;
}

export function makeDeploymentKey(rpcUrl: string, aceAddr: string): string {
    return `${deriveRpcLabel(rpcUrl)}/${aceAddr}`;
}

export function displayDeployment(key: string, dep: TrackedDeployment): string {
    return dep.alias ? `${key} (${dep.alias})` : key;
}

export function loadConfig(): Config {
    if (!existsSync(CONFIG_PATH)) return { nodes: {}, deployments: {} };
    try {
        const raw = JSON.parse(readFileSync(CONFIG_PATH, 'utf8')) as any;

        // Migrate from old format: { networks: {...}, nodes: { networkKey, ... } }
        if (raw.networks && raw.nodes) {
            const migrated: Config = { defaultNode: raw.defaultNode, nodes: {}, deployments: {} };
            for (const [nodeKey, n] of Object.entries(raw.nodes as Record<string, any>)) {
                const net = (raw.networks as Record<string, any>)[n.networkKey];
                if (!net) continue;
                migrated.nodes[nodeKey] = {
                    rpcUrl:       net.rpcUrl,
                    aceAddr:      net.aceAddr,
                    rpcApiKey:    n.rpcApiKey ?? net.rpcApiKey,
                    accountAddr:  n.accountAddr,
                    accountSk:    n.accountSk,
                    alias:        n.alias,
                    userEndpoint: n.endpoint,
                    image:        n.image,
                    platform:     n.platform,
                    gcp:          n.gcp,
                    docker:       n.docker,
                    gasStationKey: n.gasStationKey,
                };
            }
            saveConfig(migrated);
            return migrated;
        }

        raw.nodes ??= {};
        raw.deployments ??= {};
        return raw as Config;
    } catch {
        return { nodes: {}, deployments: {} };
    }
}

export function saveConfig(config: Config): void {
    if (!existsSync(CONFIG_DIR)) mkdirSync(CONFIG_DIR, { recursive: true });
    writeFileSync(CONFIG_PATH, JSON.stringify(config, null, 2) + '\n', { mode: 0o600 });
}

export function resolveDefaultNode(config: Config): TrackedNode | undefined {
    if (!config.defaultNode) return undefined;
    return config.nodes[config.defaultNode];
}

export function resolveDefaultDeployment(config: Config): TrackedDeployment | undefined {
    if (!config.defaultDeployment) return undefined;
    return config.deployments[config.defaultDeployment];
}
