// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** The endpoints of a Cloud Run node, learned after its deploy script ran. */

import { confirm, input } from '@inquirer/prompts';
import { execSync } from 'child_process';

import { captureCloudRunUrl } from '../auto-deploy.js';
import type { GcpConfig } from '../config.js';
import { cloudRunUrl } from '../node-runtime/gcp.js';
import { endpointError } from '../node-runtime/validate.js';

async function reachable(url: string): Promise<boolean> {
    try {
        await fetch(url, { method: 'GET', signal: AbortSignal.timeout(3000) });
        return true;
    } catch {
        return false;
    }
}

/** Warn (never fail: the profile must still be saved) when an endpoint does not answer. */
export async function warnIfUnreachable(label: string, url: string): Promise<void> {
    if (!(await reachable(url))) console.log(`  ⚠ The ${label} ${url} does not answer yet.`);
}

function projectNumber(project: string): string | undefined {
    try {
        const out = execSync(`gcloud projects describe ${project} --format='value(projectNumber)'`, {
            encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
        }).trim();
        return out || undefined;
    } catch {
        return undefined;
    }
}

async function promptEndpoint(label: string, defaultValue?: string): Promise<string> {
    for (;;) {
        const url = (await input({ message: `The node's ${label}`, default: defaultValue })).trim();
        const error = url ? endpointError(label, url) : `${label} is required`;
        if (error) { console.log(`  ✗ ${error}`); continue; }
        if (await reachable(url)) return url;
        if (await confirm({ message: `${url} does not answer. Use it anyway?`, default: false })) return url;
    }
}

/**
 * The user endpoint (the Handler's URL) and the peer endpoint (the Maintainer's deterministic
 * URL), unless the profile already names them. Asked for when they are not known (interactive).
 */
export async function gcpEndpoints(
    g: GcpConfig, given: { user?: string; peer?: string }, ran: boolean, nonInteractive: boolean,
): Promise<{ user: string; peer: string }> {
    const number = ran && !given.peer ? projectNumber(g.project) : undefined;
    let user = given.user ?? (ran ? captureCloudRunUrl(g.handlerServiceName, g.project, g.region) : undefined);
    let peer = given.peer ?? (number ? cloudRunUrl(g.maintainerServiceName, number, g.region) : undefined);
    if (nonInteractive) {
        if (!user || !peer) throw new Error('Could not learn the Cloud Run URLs: pass --user-endpoint and --peer-endpoint.');
    } else {
        user = given.user ?? await promptEndpoint('user endpoint (the Handler URL)', user);
        peer = given.peer ?? await promptEndpoint('peer endpoint (the Maintainer URL)', peer);
    }
    return { user, peer };
}
