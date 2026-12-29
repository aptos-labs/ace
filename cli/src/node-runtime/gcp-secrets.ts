// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Secrets of a Cloud Run node. They go to Secret Manager and reach the services as env vars; the
 * printed script names them but never holds their values.
 */

import type { S3Credentials } from '../config.js';
import { shellQuote, type NodeLaunch } from './run-args.js';

/** Env vars a node read secrets from before they moved into `ACE_CONFIG_JSON` (drift checks still read them). */
export const GCP_SECRET_ENV = {
    accountSk:            'ACE_ACCOUNT_SK',
    deploymentApiKey:     'ACE_DEPLOYMENT_APIKEY',
    deploymentGasKey:     'ACE_DEPLOYMENT_GASKEY',
    aptosMainnetApiKey:   'ACE_APTOS_MAINNET_APIKEY',
    aptosTestnetApiKey:   'ACE_APTOS_TESTNET_APIKEY',
    aptosLocalnetApiKey:  'ACE_APTOS_LOCALNET_APIKEY',
    aptosShelbynetApiKey: 'ACE_APTOS_SHELBYNET_APIKEY',
    aptosShelbyPrivateBetaApiKey: 'ACE_APTOS_SHELBY_PRIVATE_BETA_APIKEY',
} as const;

/** The node's secrets in one JSON (`accountSk`, `stateStore`, API keys). */
export const GCP_CONFIG_ENV = 'ACE_CONFIG_JSON';

/** Where an `s3://` store's credentials reach the node. */
export const GCP_S3_ENV = { accessKeyId: 'AWS_ACCESS_KEY_ID', secretAccessKey: 'AWS_SECRET_ACCESS_KEY' } as const;

export interface GcpDeployScript {
    /** Script printed to the terminal. It references secret env vars but never contains secret values. */
    display: string;
    /** Script passed to `bash -c` for auto-run. Same text as display; values arrive via `env`. */
    run: string;
    /** Secret values supplied to auto-run only. */
    env: Record<string, string>;
}

export interface SecretBinding {
    envName: string;
    secretName: string;
    value: string;
}

export function gcpConfigSecretId(prefix: string): string {
    return `${prefix}-config`;
}

export function gcpSecretId(prefix: string, envName: string): string {
    const suffix = envName.toLowerCase().replace(/^ace_/, '').replace(/_/g, '-');
    return `${prefix}-${suffix}`;
}

/** The `ACE_CONFIG_JSON` the node reads its secrets from. */
export function runtimeConfigJson(l: Pick<NodeLaunch, 'accountSk' | 'stateStore' | 'rpcApiKey' | 'gasStationKey' | 'chainRpc'>): string {
    const r = l.chainRpc ?? {};
    const opt = (key: string, v?: string) => (v ? { [key]: v } : {});
    return JSON.stringify({
        accountSk:  l.accountSk,
        stateStore: l.stateStore,
        ...opt('deploymentApiKey', l.rpcApiKey),
        ...opt('deploymentGasKey', l.gasStationKey),
        ...opt('aptosMainnetApiKey', r.aptosMainnetApikey),
        ...opt('aptosTestnetApiKey', r.aptosTestnetApikey),
        ...opt('aptosLocalnetApiKey', r.aptosLocalnetApikey),
        ...opt('aptosShelbynetApiKey', r.aptosShelbynetApikey),
        ...opt('aptosShelbyPrivateBetaApiKey', r.aptosShelbyPrivateBetaApikey),
    });
}

/** The config secret, and an `s3://` store's credentials when there are any. */
export function secretBindings(prefix: string, configJson: string, s3?: S3Credentials): SecretBinding[] {
    const config = { envName: GCP_CONFIG_ENV, secretName: gcpConfigSecretId(prefix), value: configJson };
    if (!s3) return [config];
    return [
        config,
        { envName: GCP_S3_ENV.accessKeyId, secretName: gcpSecretId(prefix, GCP_S3_ENV.accessKeyId), value: s3.accessKeyId },
        { envName: GCP_S3_ENV.secretAccessKey, secretName: gcpSecretId(prefix, GCP_S3_ENV.secretAccessKey), value: s3.secretAccessKey },
    ];
}

/** Script lines that store each binding's env var as a new version of its secret. Needs `RUN_SA`. */
export function cloudRunSecretSetup(project: string, bindings: SecretBinding[]): string[] {
    const p = shellQuote(project);
    return [
        `# Store the node's secrets in Secret Manager. Auto-run supplies these env vars from the local`,
        `# ACE profile without printing their values. For manual runs, export them first:`,
        `#   ${bindings.map(b => b.envName).join(', ')}`,
        `ensure_secret_version() {`,
        `  local secret_name="$1"`,
        `  local env_name="$2"`,
        `  if [ -z "\${!env_name:-}" ]; then`,
        `    echo "Missing $env_name; export it before running this script." >&2`,
        `    exit 1`,
        `  fi`,
        `  gcloud secrets describe "$secret_name" --project ${p} >/dev/null 2>&1 || \\`,
        `    gcloud secrets create "$secret_name" --project ${p} --replication-policy=automatic >/dev/null`,
        `  gcloud secrets add-iam-policy-binding "$secret_name" --project ${p} \\`,
        `    --member "serviceAccount:$RUN_SA" --role roles/secretmanager.secretAccessor --quiet >/dev/null`,
        `  printf '%s' "\${!env_name}" | \\`,
        `    gcloud secrets versions add "$secret_name" --project ${p} --data-file=- >/dev/null`,
        `}`,
        ...bindings.map(b => `ensure_secret_version ${shellQuote(b.secretName)} ${shellQuote(b.envName)}`),
        ``,
    ];
}

export function cloudRunSecretFlags(bindings: SecretBinding[]): string[] {
    return [
        `  --service-account=\${RUN_SA}`,
        `  --set-secrets=${bindings.map(b => `${b.envName}=${b.secretName}:latest`).join(',')}`,
    ];
}

export function secretEnv(bindings: SecretBinding[]): Record<string, string> {
    return Object.fromEntries(bindings.map(b => [b.envName, b.value]));
}
