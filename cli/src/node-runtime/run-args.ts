// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** `network-node run` arguments (flags of `worker-components/network-node/src/main.rs`). */

import type { ChainRpcOverrides } from '../config.js';

/** What a node's processes are started with. */
export interface NodeLaunch {
    /** The deployment's fullnode as the node reaches it (`--ace-deployment-api`). */
    rpcUrl: string;
    /** The deployment's core address. */
    aceAddr: string;
    accountAddr: string;
    accountSk: string;
    rpcApiKey?: string;
    gasStationKey?: string;
    chainRpc?: ChainRpcOverrides;
    stateStore: string;
    userEndpoint: string;
    peerEndpoint: string;
}

/** `includeSecrets: false` leaves out every flag whose value is secret; the node then reads them from its environment. */
export interface ArgOpts {
    includeSecrets?: boolean;
}

/** Deployment and account flags. */
export function deploymentArgs(
    l: Pick<NodeLaunch, 'rpcUrl' | 'aceAddr' | 'rpcApiKey' | 'gasStationKey' | 'accountAddr' | 'accountSk'>,
    opts: ArgOpts = {},
): string[] {
    const secrets = opts.includeSecrets ?? true;
    return [
        `--ace-deployment-api=${l.rpcUrl}`,
        `--ace-deployment-addr=${l.aceAddr}`,
        ...(secrets && l.rpcApiKey     ? [`--ace-deployment-apikey=${l.rpcApiKey}`]     : []),
        ...(secrets && l.gasStationKey ? [`--ace-deployment-gaskey=${l.gasStationKey}`] : []),
        `--account-addr=${l.accountAddr}`,
        ...(secrets ? [`--account-sk=${l.accountSk}`] : []),
    ];
}

/** The state store and the two endpoints the node registers. */
export function pqArgs(l: NodeLaunch, opts: ArgOpts = {}): string[] {
    const secrets = opts.includeSecrets ?? true;
    return [
        ...(secrets ? [`--state-store=${l.stateStore}`] : []),
        `--user-endpoint=${l.userEndpoint}`,
        `--peer-endpoint=${l.peerEndpoint}`,
    ];
}

export function chainRpcArgs(r?: ChainRpcOverrides, opts: ArgOpts = {}): string[] {
    if (!r) return [];
    const secrets = opts.includeSecrets ?? true;
    const f = (flag: string, val?: string) => val ? [`${flag}${val}`] : [];
    const k = (flag: string, val?: string) => secrets ? f(flag, val) : [];
    return [
        ...f('--aptos-mainnet-api=', r.aptosMainnetApi),
        ...k('--aptos-mainnet-apikey=', r.aptosMainnetApikey),
        ...f('--aptos-testnet-api=', r.aptosTestnetApi),
        ...k('--aptos-testnet-apikey=', r.aptosTestnetApikey),
        ...f('--aptos-localnet-api=', r.aptosLocalnetApi),
        ...k('--aptos-localnet-apikey=', r.aptosLocalnetApikey),
        ...f('--aptos-shelbynet-api=', r.aptosShelbynetApi),
        ...k('--aptos-shelbynet-apikey=', r.aptosShelbynetApikey),
        ...f('--aptos-shelby-private-beta-api=', r.aptosShelbyPrivateBetaApi),
        ...k('--aptos-shelby-private-beta-apikey=', r.aptosShelbyPrivateBetaApikey),
    ];
}

/** One process that serves the user port and the peer port. */
export function monolithRunArgs(l: NodeLaunch, port: string, peerPort: string, opts: ArgOpts = {}): string[] {
    return [
        'run',
        ...deploymentArgs(l, opts),
        ...pqArgs(l, opts),
        `--port=${port}`,
        `--peer-port=${peerPort}`,
        ...chainRpcArgs(l.chainRpc, opts),
    ];
}

/** Environment variables the node reads the secret flags from, for the values `l` has. */
export function secretEnvNames(l: NodeLaunch): string[] {
    const r = l.chainRpc ?? {};
    return [
        'ACE_ACCOUNT_SK',
        'ACE_STATE_STORE',
        ...(l.rpcApiKey ? ['ACE_DEPLOYMENT_APIKEY'] : []),
        ...(l.gasStationKey ? ['ACE_DEPLOYMENT_GASKEY'] : []),
        ...(r.aptosMainnetApikey ? ['ACE_APTOS_MAINNET_APIKEY'] : []),
        ...(r.aptosTestnetApikey ? ['ACE_APTOS_TESTNET_APIKEY'] : []),
        ...(r.aptosLocalnetApikey ? ['ACE_APTOS_LOCALNET_APIKEY'] : []),
        ...(r.aptosShelbynetApikey ? ['ACE_APTOS_SHELBYNET_APIKEY'] : []),
        ...(r.aptosShelbyPrivateBetaApikey ? ['ACE_APTOS_SHELBY_PRIVATE_BETA_APIKEY'] : []),
    ];
}

/** Multi-line display of a command: one flag per line. */
export function multiline(head: string, args: string[]): string {
    return [head, ...args.map(a => `  ${a}`)].join(' \\\n');
}

export function shellQuote(v: string): string {
    return `'${v.replace(/'/g, `'\\''`)}'`;
}

/** `v` as one shell word: unchanged when it holds no shell metacharacter. */
export function shellWord(v: string): string {
    return /^[A-Za-z0-9_\-+=:,./@%]+$/.test(v) ? v : shellQuote(v);
}
