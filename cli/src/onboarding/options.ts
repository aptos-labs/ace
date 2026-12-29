// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** `ace node new` flags: the non-interactive form. */

import type { ChainRpcOverrides } from '../config.js';
import { GCP_MONOLITH_REFUSAL, type ParsedNodeForm, type Scheme, type SchemeDefaults } from '../node-schemes/index.js';
import { CHAIN_RPC_KEYS } from '../node-schemes/lines.js';
import { nonEmpty, type NetworkDetails } from './network.js';

export interface NodeNewOptions {
    nonInteractive?: boolean;
    yes?: boolean;
    json?: boolean;
    deployment?: string;
    deploymentBlob?: string;
    rpcUrl?: string;
    aceAddr?: string;
    rpcApiKey?: string;
    gasStationKey?: string;
    platform?: string;
    mode?: string;
    alias?: string;
    image?: string;
    project?: string;
    region?: string;
    maintainerServiceName?: string;
    handlerServiceName?: string;
    handlerMaxInstances?: string;
    containerName?: string;
    repoPath?: string;
    port?: string;
    peerPort?: string;
    stateStore?: string;
    s3AccessKeyId?: string;
    s3SecretAccessKey?: string;
    userEndpoint?: string;
    peerEndpoint?: string;
    chainRpcJson?: string;
}

const NON_INTERACTIVE_FLAGS: (keyof NodeNewOptions)[] = [
    'nonInteractive', 'deployment', 'deploymentBlob', 'rpcUrl', 'aceAddr', 'platform', 'mode', 'alias', 'image',
    'project', 'region', 'maintainerServiceName', 'handlerServiceName', 'handlerMaxInstances', 'containerName',
    'repoPath', 'port', 'peerPort', 'stateStore', 's3AccessKeyId', 's3SecretAccessKey', 'userEndpoint', 'peerEndpoint',
    'chainRpcJson',
];

export function isNonInteractiveNodeNew(opts: NodeNewOptions): boolean {
    return NON_INTERACTIVE_FLAGS.some(k => !!opts[k]);
}

export function schemeFromOptions(opts: NodeNewOptions, isLocalnet: boolean): Scheme {
    if (opts.mode === 'metadata-management-only') return 'metadata-management-only';
    const platform = opts.platform ?? 'gcp';
    if (platform === 'gcp') {
        if (opts.mode === 'monolith') throw new Error(GCP_MONOLITH_REFUSAL);
        if (opts.mode && opts.mode !== 'microservices') throw new Error('--mode must be "microservices" or "metadata-management-only" with --platform gcp.');
        if (isLocalnet) throw new Error('GCP Cloud Run is unavailable for localnet deployments.');
        if (!opts.yes && (!opts.userEndpoint || !opts.peerEndpoint)) {
            throw new Error('Without --yes the CLI does not deploy, so it cannot learn the Cloud Run URLs: pass --yes, or ' +
                '--user-endpoint (the Handler URL) and --peer-endpoint (the Maintainer URL).');
        }
        return 'gcp-cloudrun-microservices';
    }
    if (platform === 'docker' || platform === 'local') {
        if (opts.mode && opts.mode !== 'monolith') throw new Error(`--platform ${platform} runs a monolith only.`);
        return platform === 'docker' ? 'docker-monolith' : 'local-build-monolith';
    }
    throw new Error('--platform must be "gcp", "docker" or "local".');
}

function parseChainRpcJson(raw: string | undefined): ChainRpcOverrides | undefined {
    if (!raw) return undefined;
    let parsed: unknown;
    try {
        parsed = JSON.parse(raw);
    } catch (e) {
        throw new Error(`--chain-rpc-json is not valid JSON: ${(e as Error).message}`);
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        throw new Error('--chain-rpc-json must be a JSON object.');
    }
    const out: ChainRpcOverrides = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        if (!CHAIN_RPC_KEYS.includes(k as keyof ChainRpcOverrides)) {
            throw new Error(`Unknown --chain-rpc-json key "${k}". Allowed: ${CHAIN_RPC_KEYS.join(', ')}.`);
        }
        if (typeof v !== 'string') throw new Error(`--chain-rpc-json key "${k}" must be a string.`);
        if (v) (out as Record<string, string>)[k] = v;
    }
    return Object.keys(out).length > 0 ? out : undefined;
}

function parsePositiveInt(v: string | undefined, label: string, fallback: number): number {
    if (v === undefined || v === '') return fallback;
    const n = Number(v);
    if (!Number.isInteger(n) || n <= 0) throw new Error(`${label} must be a positive integer.`);
    return n;
}

function commonForm(opts: NodeNewOptions, net: NetworkDetails): ParsedNodeForm {
    return {
        alias:             nonEmpty(opts.alias),
        rpcApiKey:         nonEmpty(opts.rpcApiKey) ?? net.rpcApiKey,
        gasStationKey:     nonEmpty(opts.gasStationKey) ?? net.gasStationKey,
        chainRpc:          parseChainRpcJson(opts.chainRpcJson),
        stateStore:        nonEmpty(opts.stateStore),
        s3AccessKeyId:     nonEmpty(opts.s3AccessKeyId),
        s3SecretAccessKey: nonEmpty(opts.s3SecretAccessKey),
        userEndpoint:      nonEmpty(opts.userEndpoint),
        peerEndpoint:      nonEmpty(opts.peerEndpoint),
    };
}

/** The form the flags fill, on top of the scheme's defaults. */
export function parsedFormFromOptions(opts: NodeNewOptions, scheme: Scheme, d: SchemeDefaults, net: NetworkDetails): ParsedNodeForm {
    const common = commonForm(opts, net);
    const ports = { port: nonEmpty(opts.port) ?? d.port, peerPort: nonEmpty(opts.peerPort) ?? d.peerPort };
    switch (scheme) {
        case 'metadata-management-only':
            return common;
        case 'gcp-cloudrun-microservices':
            return {
                ...common,
                image:                 nonEmpty(opts.image) ?? d.image,
                project:               nonEmpty(opts.project) ?? d.project,
                region:                nonEmpty(opts.region) ?? d.region,
                maintainerServiceName: nonEmpty(opts.maintainerServiceName) ?? d.maintainerServiceName,
                handlerServiceName:    nonEmpty(opts.handlerServiceName) ?? d.handlerServiceName,
                handlerMaxInstances:   parsePositiveInt(opts.handlerMaxInstances, '--handler-max-instances', d.handlerMaxInstances ?? 10),
            };
        case 'docker-monolith':
            return { ...common, ...ports, image: nonEmpty(opts.image) ?? d.image, containerName: nonEmpty(opts.containerName) ?? d.containerName };
        case 'local-build-monolith':
            return { ...common, ...ports, repoPath: nonEmpty(opts.repoPath) ?? d.repoPath, logMaxMb: d.logMaxMb };
    }
}
