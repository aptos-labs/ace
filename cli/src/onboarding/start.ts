// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** Starting a node profile's runtime: `node new` starts it, `node edit` restarts it. */

import { execSync } from 'child_process';
import { mkdirSync } from 'fs';

import type { TrackedNode } from '../config.js';
import { dockerReady, gcloudReady, maybeAutoRun, runDeployScript } from '../auto-deploy.js';
import { isLocalNodeAlive, killLocalNode, logFilePath, spawnLocalNode } from '../local-process.js';
import { dockerRunCmd } from '../node-runtime/docker.js';
import { gcpDeployCmdMicroservices } from '../node-runtime/gcp-script.js';
import { dockerLaunchOf, gcpLaunchOf, launchOf } from '../node-runtime/launch.js';
import { localBinaryPath, localBuildCmd, localRunArgs } from '../node-runtime/local.js';
import { metadataRunCmd } from '../node-runtime/metadata.js';
import { storeLocalDir } from '../node-runtime/state-store.js';
import { runLogrotate, writeLogrotateConf } from './logrotate.js';

/** How to run a deploy step: ask (interactive), or run only with `--yes` (non-interactive). */
export interface RunPolicy {
    nonInteractive: boolean;
    yes?: boolean;
    /** Send the deploy output to stderr (`--json`). */
    json?: boolean;
}

async function runScript(script: string, ready: ReturnType<typeof gcloudReady>, env: Record<string, string> | undefined, p: RunPolicy): Promise<boolean> {
    if (p.nonInteractive) {
        return p.yes ? runDeployScript(script, ready, env, { stdout: p.json ? 'stderr' : 'inherit' }) : false;
    }
    return maybeAutoRun(script, ready, 'Run this now?', env, { yes: p.yes });
}

/** The directory of a `file://` or `sqlite://` store, created with the store's own mode. */
export function ensureStoreDir(stateStore: string): void {
    const dir = storeLocalDir(stateStore);
    if (dir) mkdirSync(dir, { recursive: true, mode: 0o700 });
}

async function stopLocal(pid: number): Promise<void> {
    console.log(`Stopping the old process (pid=${pid})...`);
    killLocalNode(pid);
    for (let i = 0; i < 100 && isLocalNodeAlive(pid); i++) await new Promise(r => setTimeout(r, 100));
}

/** Build `network-node` with the store's backend, stop the profile's old process, start the new one in the background. */
export async function startLocal(nodeKey: string, node: TrackedNode): Promise<{ pid: number; logFile: string }> {
    const local = node.local!;
    const build = localBuildCmd(local.repoPath, node.stateStore!);
    console.log(`\nBuilding the node binary (this may take a minute):\n  ${build}\n`);
    execSync(build, { stdio: ['ignore', process.stderr, process.stderr] });
    if (local.pid && isLocalNodeAlive(local.pid)) await stopLocal(local.pid);
    ensureStoreDir(node.stateStore!);
    const logFile = local.logFile ?? logFilePath(nodeKey);
    const pid = spawnLocalNode(localBinaryPath(local.repoPath), localRunArgs(launchOf(node), local.port, local.peerPort), logFile);
    if (local.logMaxMb) runLogrotate(writeLogrotateConf(logFile, local.logMaxMb));
    console.log(`\nNode started in background  pid=${pid}  log=${logFile}\n`);
    return { pid, logFile };
}

/** Print the `docker run` command (after `docker rm -f` when replacing a container) and offer to run it. */
export async function startDocker(node: TrackedNode, p: RunPolicy, replace = false): Promise<boolean> {
    const d = node.docker!;
    const run = dockerRunCmd(d.containerName, node.image!, d.port, d.peerPort, dockerLaunchOf(node));
    const cmd = replace ? `docker rm -f ${d.containerName} &&\n${run}` : run;
    ensureStoreDir(node.stateStore!);
    console.log(`\n${replace ? 'Restart' : 'Start'} command:\n\n${cmd}\n`);
    return runScript(cmd, dockerReady(), undefined, p);
}

/** Print the Cloud Run deploy script and offer to run it. */
export async function deployGcp(node: TrackedNode, p: RunPolicy): Promise<boolean> {
    const g = node.gcp!;
    const cmd = gcpDeployCmdMicroservices(g, node.image!, gcpLaunchOf(node));
    console.log(`\nDeploy script:\n\n${cmd.display}\n`);
    return runScript(cmd.run, gcloudReady(), cmd.env, p);
}

export function printMetadataRunCmd(node: TrackedNode): void {
    console.log('\nMetadata-management-only profile: no deploy command is run.');
    console.log('Run the node with the deployment system that manages it, e.g.:\n');
    console.log(metadataRunCmd(launchOf(node)));
    console.log();
}
