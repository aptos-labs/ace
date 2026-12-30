// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** The deployment a new node joins, and the defaults read from this machine. */

import { input } from '@inquirer/prompts';
import { execSync } from 'child_process';

import { MAX_TAGS, fetchTagsRaw } from '../docker-hub.js';
import { checkoutReleaseMajor, newestReleaseImage } from '../node-image.js';
import { resolveDeployment } from '../resolve-profile.js';
import type { NodeNewOptions } from './options.js';

export interface NetworkDetails {
    rpcUrl:     string;
    aceAddr:    string;
    rpcApiKey?: string;
    gasStationKey?: string;
}

export function nonEmpty(v: string | undefined): string | undefined {
    const s = v?.trim();
    return s ? s : undefined;
}

function parseDeploymentBlob(raw: string): NetworkDetails {
    let parsed: Record<string, unknown>;
    try {
        parsed = JSON.parse(raw) as Record<string, unknown>;
    } catch (e) {
        throw new Error(`--deployment-blob is not valid JSON: ${(e as Error).message}`);
    }
    if (typeof parsed.rpcUrl !== 'string' || typeof parsed.aceAddr !== 'string') {
        throw new Error('--deployment-blob must include string fields "rpcUrl" and "aceAddr".');
    }
    return {
        rpcUrl:        parsed.rpcUrl,
        aceAddr:       parsed.aceAddr,
        rpcApiKey:     typeof parsed.rpcApiKey === 'string' ? parsed.rpcApiKey : undefined,
        gasStationKey: typeof parsed.gasStationKey === 'string' ? parsed.gasStationKey : undefined,
    };
}

export function networkDetailsFromOptions(opts: NodeNewOptions): NetworkDetails {
    let base: Partial<NetworkDetails> = {};
    if (opts.deploymentBlob) {
        base = parseDeploymentBlob(opts.deploymentBlob);
    } else if (opts.deployment || (!opts.rpcUrl || !opts.aceAddr)) {
        const { deployment } = resolveDeployment(opts.deployment);
        base = {
            rpcUrl:        deployment.rpcUrl,
            aceAddr:       deployment.aceAddr,
            rpcApiKey:     deployment.sharedNodeApiKey,
            gasStationKey: deployment.gasStationApiKey,
        };
    }

    const rpcUrl = nonEmpty(opts.rpcUrl) ?? base.rpcUrl;
    const aceAddr = nonEmpty(opts.aceAddr) ?? base.aceAddr;
    if (!rpcUrl) throw new Error('Missing deployment RPC URL. Pass --deployment, --deployment-blob, or --rpc-url.');
    if (!aceAddr) throw new Error('Missing the deployment\'s core address. Pass --deployment, --deployment-blob, or --ace-addr.');
    return {
        rpcUrl,
        aceAddr,
        rpcApiKey:     nonEmpty(opts.rpcApiKey) ?? base.rpcApiKey,
        gasStationKey: nonEmpty(opts.gasStationKey) ?? base.gasStationKey,
    };
}

export function defaultGcpProject(): string | undefined {
    try {
        const out = execSync('gcloud config get-value project 2>/dev/null', { encoding: 'utf8' }).trim();
        return out || undefined;
    } catch {
        return undefined;
    }
}

export function defaultRepoPath(): string | undefined {
    try {
        const out = execSync('git rev-parse --show-toplevel 2>/dev/null', { encoding: 'utf8' }).trim();
        if (out && out.includes('ace')) return out;
    } catch { /* ignore */ }
    return undefined;
}

/**
 * The newest published aptoslabs/ace-node image of this checkout's release major (best effort);
 * undefined if none is published, Docker Hub cannot be reached or the release cannot be read.
 */
export async function latestReleaseImage(): Promise<string | undefined> {
    const major = checkoutReleaseMajor();
    if (major === undefined) return undefined;
    try {
        return newestReleaseImage((await fetchTagsRaw(MAX_TAGS)).map(t => t.name), major);
    } catch {
        return undefined;
    }
}

export async function promptNetworkDetails(): Promise<NetworkDetails> {
    console.log('\nACE deployment details\n');
    const blob = (await input({ message: 'Paste deployment blob from admin (or Enter to fill manually)' })).trim();
    if (blob) {
        try {
            const p = JSON.parse(blob) as Record<string, string>;
            if (typeof p.rpcUrl === 'string' && typeof p.aceAddr === 'string') {
                console.log(`  ✓ Parsed — core ${p.aceAddr.slice(0, 10)}...\n`);
                return {
                    rpcUrl:        p.rpcUrl,
                    aceAddr:       p.aceAddr,
                    rpcApiKey:     p.rpcApiKey     || undefined,
                    gasStationKey: p.gasStationKey || undefined,
                };
            }
        } catch {
            // fall through
        }
        console.log('  Could not parse blob — please fill in manually.\n');
    }

    const rpcUrl        = await input({ message: 'Deployment API URL' });
    const aceAddr       = await input({ message: 'Core address    ' });
    const rpcApiKey     = (await input({ message: 'API key         (Enter to skip)' })) || undefined;
    const gasStationKey = (await input({ message: 'Gas station key (Enter to skip)' })) || undefined;
    console.log();
    return { rpcUrl, aceAddr, rpcApiKey, gasStationKey };
}
