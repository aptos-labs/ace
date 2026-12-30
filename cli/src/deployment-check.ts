// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { exec } from 'child_process';
import { promisify } from 'util';
import type { ChainRpcOverrides, TrackedNode } from './config.js';
import {
    CLOUD_RUN_PORT,
    DEFAULT_CONTAINER_CONCURRENCY,
    DEFAULT_VPC_EGRESS,
    DEFAULT_VPC_NETWORK,
    DEFAULT_VPC_SUBNET,
    gcpNeedsVpcEgress,
} from './node-runtime/gcp.js';
import { GCP_CONFIG_ENV, GCP_S3_ENV, GCP_SECRET_ENV, gcpConfigSecretId, gcpSecretId } from './node-runtime/gcp-secrets.js';
import { dockerLaunchOf } from './node-runtime/launch.js';

const execAsync = promisify(exec);

export interface DiffRow {
    field: string;
    profile: string;
    running: string;
    secret: boolean;
    match: boolean;
    /** For microservices: which Cloud Run service this row's "Running" was read from. Unset for monolith. */
    service?: 'maintainer' | 'handler';
}

/** Discriminated container for whatever shape of services this deployment has. */
export type FetchedDeployment =
    | { kind: 'mono'; args: ParsedArgs }
    | { kind: 'microservices'; maintainer: ParsedArgs; handler: ParsedArgs };

interface ParsedArgs {
    mode?: string;
    stateStore?: string;
    userEndpoint?: string;
    peerEndpoint?: string;
    peerPort?: string;
    api?: string;
    addr?: string;
    apikey?: string;
    gaskey?: string;
    accountAddr?: string;
    accountSk?: string;
    port?: string;
    image?: string;
    chainRpc: ChainRpcOverrides;
    // Cloud Run only. `vpcNetwork`/`vpcSubnet` come from the network-interfaces
    // annotation; `vpcEgress` from vpc-access-egress annotation. All undefined
    // for docker/local, and undefined on gcp when egress is the default (public-only).
    vpcNetwork?: string;
    vpcSubnet?: string;
    vpcEgress?: string;
    /** Cloud Run only. `spec.template.spec.containerConcurrency`. */
    containerConcurrency?: number;
    /** Cloud Run only. Env var name -> Secret Manager secret ref, e.g. `secret-name:latest`. */
    secretEnv: Record<string, string>;
}

// CLI flag → TrackedNode.chainRpc key. Matches `chainRpcArgs()` in onboarding.ts
// and the `--*-api/--*-apikey` flag set declared in worker-components/network-node/src/main.rs.
const CHAIN_RPC_FLAGS: Record<string, keyof ChainRpcOverrides> = {
    'aptos-mainnet-api':       'aptosMainnetApi',
    'aptos-mainnet-apikey':    'aptosMainnetApikey',
    'aptos-testnet-api':       'aptosTestnetApi',
    'aptos-testnet-apikey':    'aptosTestnetApikey',
    'aptos-localnet-api':      'aptosLocalnetApi',
    'aptos-localnet-apikey':   'aptosLocalnetApikey',
    'aptos-shelbynet-api':     'aptosShelbynetApi',
    'aptos-shelbynet-apikey':  'aptosShelbynetApikey',
    'aptos-shelby-private-beta-api':    'aptosShelbyPrivateBetaApi',
    'aptos-shelby-private-beta-apikey': 'aptosShelbyPrivateBetaApikey',
};

const CHAIN_RPC_SECRET: Partial<Record<keyof ChainRpcOverrides, boolean>> = {
    aptosMainnetApikey:  true,
    aptosTestnetApikey:  true,
    aptosLocalnetApikey: true,
    aptosShelbynetApikey: true,
    aptosShelbyPrivateBetaApikey: true,
};

const CHAIN_RPC_SECRET_ENVS: Partial<Record<keyof ChainRpcOverrides, string>> = {
    aptosMainnetApikey:  GCP_SECRET_ENV.aptosMainnetApiKey,
    aptosTestnetApikey:  GCP_SECRET_ENV.aptosTestnetApiKey,
    aptosLocalnetApikey: GCP_SECRET_ENV.aptosLocalnetApiKey,
    aptosShelbynetApikey: GCP_SECRET_ENV.aptosShelbynetApiKey,
    aptosShelbyPrivateBetaApikey: GCP_SECRET_ENV.aptosShelbyPrivateBetaApiKey,
};

function parseNodeArgs(args: string[]): ParsedArgs {
    const p: ParsedArgs = { chainRpc: {}, secretEnv: {} };
    for (const arg of args) {
        const m = arg.match(/^--([^=]+)=([\s\S]*)$/);
        if (!m) continue;
        const [, k, v] = m;
        if      (k === 'mode')                  p.mode = v;
        else if (k === 'state-store')           p.stateStore = v;
        else if (k === 'user-endpoint')         p.userEndpoint = v;
        else if (k === 'peer-endpoint')         p.peerEndpoint = v;
        else if (k === 'peer-port')             p.peerPort = v;
        else if (k === 'ace-deployment-api')    p.api = v;
        else if (k === 'ace-deployment-addr')   p.addr = v;
        else if (k === 'ace-deployment-apikey') p.apikey = v;
        else if (k === 'ace-deployment-gaskey') p.gaskey = v;
        else if (k === 'account-addr')          p.accountAddr = v;
        else if (k === 'account-sk')            p.accountSk = v;
        else if (k === 'port')                  p.port = v;
        else if (k in CHAIN_RPC_FLAGS)          p.chainRpc[CHAIN_RPC_FLAGS[k]!] = v;
    }
    return p;
}

async function fetchDockerDeployment(containerName: string): Promise<ParsedArgs> {
    let argsOut: string, imgOut: string;
    try {
        ([{ stdout: argsOut }, { stdout: imgOut }] = await Promise.all([
            execAsync(`docker inspect ${containerName} --format '{{json .Args}}'`),
            execAsync(`docker inspect ${containerName} --format '{{.Config.Image}}'`),
        ]));
    } catch (e) {
        if (String(e).toLowerCase().includes('no such object')) {
            throw new Error(`Container "${containerName}" not running — start it with the docker command above`);
        }
        throw e;
    }
    const parsed = parseNodeArgs(JSON.parse(argsOut.trim()) as string[]);
    parsed.image = imgOut.trim().replace(/^docker\.io\//, '');
    return parsed;
}

async function fetchGcpDeployment(serviceName: string, project: string, region: string): Promise<ParsedArgs> {
    const { stdout } = await execAsync(
        `gcloud run services describe ${serviceName} --project ${project} --region ${region} --format=json`,
    );
    const svc = JSON.parse(stdout) as any;
    const container = svc?.spec?.template?.spec?.containers?.[0];
    if (!container) throw new Error('No container in service spec');
    const parsed = parseNodeArgs((container.args as string[]) ?? []);
    parsed.image = ((container.image as string) ?? '').replace(/^docker\.io\//, '');
    for (const env of (container.env ?? []) as any[]) {
        const name = env?.name;
        const secretKeyRef = env?.valueFrom?.secretKeyRef;
        if (typeof name === 'string' && typeof secretKeyRef?.name === 'string') {
            const key = typeof secretKeyRef.key === 'string' ? secretKeyRef.key : undefined;
            parsed.secretEnv[name] = key ? `${secretKeyRef.name}:${key}` : secretKeyRef.name;
        }
    }
    // VPC config: stored in template annotations on the running revision.
    // `network-interfaces` is a JSON array (Direct VPC egress); `vpc-access-connector`
    // is the legacy connector path. We only emit Direct VPC egress in gcpDeployCmd,
    // but we read both to surface drift in either direction.
    const ann = (svc?.spec?.template?.metadata?.annotations ?? {}) as Record<string, string>;
    const niRaw = ann['run.googleapis.com/network-interfaces'];
    if (niRaw) {
        try {
            const arr = JSON.parse(niRaw) as { network?: string; subnetwork?: string }[];
            if (arr.length > 0) {
                parsed.vpcNetwork = arr[0]!.network;
                parsed.vpcSubnet = arr[0]!.subnetwork;
            }
        } catch { /* malformed annotation — ignore */ }
    }
    parsed.vpcEgress = ann['run.googleapis.com/vpc-access-egress'];
    const cc = svc?.spec?.template?.spec?.containerConcurrency;
    if (typeof cc === 'number') parsed.containerConcurrency = cc;
    return parsed;
}

export async function fetchDeployment(node: TrackedNode): Promise<FetchedDeployment | Error | null> {
    try {
        if (node.platform === 'docker' && node.docker) {
            const args = await fetchDockerDeployment(node.docker.containerName);
            return { kind: 'mono', args };
        }
        if (node.platform === 'gcp' && node.gcp) {
            const { project, region, maintainerServiceName, handlerServiceName } = node.gcp;
            const [maintainer, handler] = await Promise.all([
                fetchGcpDeployment(maintainerServiceName, project, region),
                fetchGcpDeployment(handlerServiceName, project, region),
            ]);
            return { kind: 'microservices', maintainer, handler };
        }
        if (node.platform === 'local')
            return null; // local processes aren't introspectable; skip diff
        return new Error('No deployment platform configured');
    } catch (e) {
        return e instanceof Error ? e : new Error(String(e));
    }
}

type Adder = (field: string, profile: string | undefined, run: string | undefined, secret?: boolean) => void;

function makeAdder(rows: DiffRow[], service?: 'maintainer' | 'handler'): Adder {
    return (field, profile, run, secret = false) => {
        const p = profile ?? '', r = run ?? '';
        rows.push({ field, profile: p, running: r, secret, match: p === r, service });
    };
}

/** Per-chain-RPC override rows. Always read from `running` since only worker code (mono or handler) has them. */
function addChainRpcRows(
    add: Adder,
    profileRpc: ChainRpcOverrides,
    running: ParsedArgs,
    gcpSecretPrefix?: string,
): void {
    for (const [flag, key] of Object.entries(CHAIN_RPC_FLAGS)) {
        const p = profileRpc[key];
        const envName = CHAIN_RPC_SECRET_ENVS[key];
        if (envName && gcpSecretPrefix) {
            addGcpSecretRow(add, flag, gcpSecretPrefix, envName, p, running, running.chainRpc[key]);
            continue;
        }
        const r = running.chainRpc[key];
        if (p || r) add(flag, p, r, CHAIN_RPC_SECRET[key] ?? false);
    }
}

function secretRefName(ref?: string): string | undefined {
    return ref?.replace(/:.*$/, '');
}

function addGcpSecretRow(
    add: Adder,
    field: string,
    secretPrefix: string | undefined,
    envName: string,
    profileValue: string | undefined,
    running: ParsedArgs,
    runningArgValue?: string,
): void {
    const configActual = secretRefName(running.secretEnv[GCP_CONFIG_ENV]);
    if (configActual && profileValue) {
        const expected = secretPrefix ? gcpConfigSecretId(secretPrefix) : undefined;
        add(field, expected, configActual, true);
        return;
    }

    const legacyActual = secretRefName(running.secretEnv[envName]);
    if (legacyActual) {
        const expected = secretPrefix && profileValue ? gcpSecretId(secretPrefix, envName) : undefined;
        add(field, expected, legacyActual, true);
    } else if (profileValue || runningArgValue) {
        // Backward compatibility for Cloud Run services deployed before secrets
        // moved from --args into Secret Manager.
        add(field, profileValue, runningArgValue, true);
    }
}

function addSecretRow(
    add: Adder,
    field: string,
    profileValue: string | undefined,
    runningArgValue: string | undefined,
    running: ParsedArgs,
    gcpSecretPrefix: string | undefined,
    envName: string,
): void {
    if (gcpSecretPrefix) {
        addGcpSecretRow(add, field, gcpSecretPrefix, envName, profileValue, running, runningArgValue);
    } else if (profileValue || runningArgValue) {
        add(field, profileValue, runningArgValue, true);
    }
}

/** Compare a single Cloud Run service's VPC config against the expected config. */
function addVpcRows(
    add: Adder,
    running: ParsedArgs,
    expected: { network?: string; subnet?: string; egress?: string },
): void {
    // Cloud Run records `network` / `subnetwork` as resource paths; trim to the trailing name.
    const lastPathPart = (v: string | undefined) => v?.replace(/^.*\//, '');
    const runningNetwork = lastPathPart(running.vpcNetwork);
    const runningSubnet  = lastPathPart(running.vpcSubnet);
    if (expected.network || runningNetwork)   add('vpc-network', expected.network, runningNetwork);
    if (expected.subnet  || runningSubnet)    add('vpc-subnet',  expected.subnet,  runningSubnet);
    if (expected.egress  || running.vpcEgress) add('vpc-egress', expected.egress,  running.vpcEgress);
    const cc = running.containerConcurrency;
    if (typeof cc === 'number' && cc !== DEFAULT_CONTAINER_CONCURRENCY) {
        add('concurrency', String(DEFAULT_CONTAINER_CONCURRENCY), String(cc));
    }
}

/** The chain RPC overrides a Docker node runs with (a localnet API through the Docker host). */
function dockerChainRpc(node: TrackedNode): ChainRpcOverrides {
    try { return dockerLaunchOf(node).chainRpc ?? {}; } catch { return node.chainRpc ?? {}; }
}

/** A Docker monolith: everything is in its arguments. */
function computeDiffMono(node: TrackedNode, running: ParsedArgs): DiffRow[] {
    const rows: DiffRow[] = [];
    const add = makeAdder(rows);
    add('api',          node.nodeRpcUrl ?? node.rpcUrl, running.api);
    add('addr',         node.aceAddr,                   running.addr);
    addSecretRow(add, 'apikey', node.rpcApiKey, running.apikey, running, undefined, GCP_SECRET_ENV.deploymentApiKey);
    addSecretRow(add, 'gaskey', node.gasStationKey, running.gaskey, running, undefined, GCP_SECRET_ENV.deploymentGasKey);
    add('account-addr', node.accountAddr, running.accountAddr);
    addSecretRow(add, 'account-sk', node.accountSk, running.accountSk, running, undefined, GCP_SECRET_ENV.accountSk);
    add('state-store', node.stateStore, running.stateStore, true);
    add('user-endpoint', node.userEndpoint, running.userEndpoint);
    add('peer-endpoint', node.peerEndpoint, running.peerEndpoint);
    add('port', node.docker?.port, running.port);
    add('peer-port', node.docker?.peerPort, running.peerPort);
    if (node.image || running.image) add('image', node.image, running.image);
    addChainRpcRows(add, dockerChainRpc(node), running);
    return rows;
}

/** The state store and an `s3://` store's credentials, as secret references of one Cloud Run service. */
function addStoreSecretRows(add: Adder, node: TrackedNode, running: ParsedArgs, prefix: string): void {
    addGcpSecretRow(add, 'state-store', prefix, 'ACE_STATE_STORE', node.stateStore, running, running.stateStore);
    for (const envName of [GCP_S3_ENV.accessKeyId, GCP_S3_ENV.secretAccessKey]) {
        const actual = secretRefName(running.secretEnv[envName]);
        const expected = node.stateStoreS3 ? gcpSecretId(prefix, envName) : undefined;
        if (actual || expected) add(envName, expected, actual, true);
    }
}

/**
 * Microservices diff: the node is two Cloud Run services that share the config secret.
 *   - The Maintainer carries the deployment, account and endpoint arguments.
 *   - The Handler carries the per-chain RPC overrides.
 *   - Both carry the image, the state store (config secret) and the VPC rule.
 */
function computeDiffMicroservices(node: TrackedNode, maintainer: ParsedArgs, handler: ParsedArgs): DiffRow[] {
    const rows: DiffRow[] = [];
    const addM = makeAdder(rows, 'maintainer');
    const addH = makeAdder(rows, 'handler');
    const prefix = node.gcp!.maintainerServiceName;

    addM('mode', 'maintainer', maintainer.mode);
    addM('api',  node.nodeRpcUrl ?? node.rpcUrl, maintainer.api);
    addM('addr', node.aceAddr,                   maintainer.addr);
    addSecretRow(addM, 'apikey', node.rpcApiKey, maintainer.apikey, maintainer, prefix, GCP_SECRET_ENV.deploymentApiKey);
    addSecretRow(addM, 'gaskey', node.gasStationKey, maintainer.gaskey, maintainer, prefix, GCP_SECRET_ENV.deploymentGasKey);
    addM('account-addr', node.accountAddr, maintainer.accountAddr);
    addSecretRow(addM, 'account-sk', node.accountSk, maintainer.accountSk, maintainer, prefix, GCP_SECRET_ENV.accountSk);
    addM('user-endpoint', node.userEndpoint, maintainer.userEndpoint);
    addM('peer-endpoint', node.peerEndpoint, maintainer.peerEndpoint);
    addM('peer-port', String(CLOUD_RUN_PORT), maintainer.peerPort);
    addStoreSecretRows(addM, node, maintainer, prefix);
    if (node.image || maintainer.image) addM('image', node.image, maintainer.image);

    addH('mode', 'handler', handler.mode);
    addH('port', String(CLOUD_RUN_PORT), handler.port);
    addStoreSecretRows(addH, node, handler, prefix);
    if (node.image || handler.image) addH('image', node.image, handler.image);
    addChainRpcRows(addH, node.chainRpc ?? {}, handler, prefix);

    const vpc = node.stateStore && gcpNeedsVpcEgress({ rpcUrl: node.rpcUrl, chainRpc: node.chainRpc, stateStore: node.stateStore });
    const expected = vpc
        ? { network: DEFAULT_VPC_NETWORK, subnet: DEFAULT_VPC_SUBNET, egress: DEFAULT_VPC_EGRESS }
        : {};
    addVpcRows(addM, maintainer, expected);
    addVpcRows(addH, handler, expected);
    return rows;
}

export function computeDiff(node: TrackedNode, fetched: FetchedDeployment): DiffRow[] {
    if (fetched.kind === 'mono') return computeDiffMono(node, fetched.args);
    return computeDiffMicroservices(node, fetched.maintainer, fetched.handler);
}

export function hasOutdated(rows: DiffRow[]): boolean {
    return rows.some(r => !r.match);
}
