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
 *   * `monolith`      — one Cloud Run service does everything.
 *   * `microservices` — Maintainer (internal, min=max=1) + Handler (public,
 *                       scales) pair, talking to each other via the Handler's
 *                       service account + the Maintainer's URL (PQ pulls are forwarded there).
 *   * `metadata-management-only` — runtime is externally managed. The CLI
 *                       persists credentials/on-chain metadata only and does
 *                       not emit or run deployment commands.
 *
 * `docker` and `local` are always monolith today. Missing field defaults to
 * `monolith` for backwards compat with v2.2.x-and-earlier tracked nodes.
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

export interface GcpConfig {
    project: string;
    region: string;
    /** Monolith mode: name of the single Cloud Run service. Required iff mode='monolith'. */
    serviceName?: string;
    /** Microservices mode — internal-only Maintainer service. Required iff mode='microservices'. */
    maintainerServiceName?: string;
    /** Microservices mode — public Handler service. Required iff mode='microservices'. */
    handlerServiceName?: string;
    /** Microservices mode — Cloud Run autoscaling cap on the Handler. */
    handlerMaxInstances?: number;
}

export interface DockerConfig {
    containerName: string;
    port: string;
}

export interface LocalConfig {
    repoPath: string;
    port: string;
    pid?: number;         // PID of the background process started by the CLI
    logFile?: string;     // Absolute path to the log file
    logMaxMb?: number;    // Max log file size in MB for logrotate config
}

/**
 * An ACE deployment you operate. Created by `ace deployment new`; persists the operator key and
 * the RPC config.
 *
 * `aceAddr` is the deployment's core address: the core package is published at the operator's
 * account, so `aceAddr` and `adminAddress` are the same account. Every read goes through the
 * core (`core::current()` names the version that runs the network).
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
    endpoint?:      string;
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
                    endpoint:     n.endpoint,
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
