// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** Start a fresh Aptos localnet (with faucet) for one scenario run. */

import { execFile, spawn, type ChildProcess } from 'child_process';
import * as readline from 'readline';

import { FAUCET_URL, LOCALNET_URL } from './config';
import { sleep, waitFor } from './helpers';

async function reachable(url: string): Promise<boolean> {
    try {
        return (await fetch(url, { signal: AbortSignal.timeout(1000) })).ok;
    } catch {
        return false;
    }
}

async function localnetHealthy(): Promise<boolean> {
    const [rpc, faucet] = await Promise.all([reachable(LOCALNET_URL), reachable(`${FAUCET_URL}/`)]);
    return rpc && faucet;
}

/** On a TTY: ask whether to kill the running localnet. Resolves after one line or 10 s. */
function promptKillExistingLocalnet(): Promise<'yes' | 'no' | 'timeout'> {
    return new Promise((resolve) => {
        const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
        let settled = false;
        const finish = (v: 'yes' | 'no' | 'timeout') => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            rl.close();
            resolve(v);
        };
        const timer = setTimeout(() => finish('timeout'), 10_000);
        rl.question(`A localnet appears to be running at ${LOCALNET_URL}.\nKill it and start a fresh one? [y/N] `, (answer) => {
            const a = answer.trim().toLowerCase();
            finish(a === 'y' || a === 'yes' ? 'yes' : 'no');
        });
    });
}

function listeningPids(port: number): Promise<number[]> {
    return new Promise((resolve) => {
        execFile('lsof', ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN', '-t'], { encoding: 'utf8' }, (err, stdout) => {
            if (err) return resolve([]);
            const pids = stdout.trim().split('\n').filter(Boolean).map(Number).filter((n) => !Number.isNaN(n));
            resolve([...new Set(pids)]);
        });
    });
}

async function killListeners(port: number): Promise<void> {
    for (const signal of ['SIGTERM', 'SIGKILL'] as const) {
        for (const pid of await listeningPids(port)) {
            try {
                process.kill(pid, signal);
            } catch {
                // already gone, or not ours
            }
        }
        await sleep(500);
    }
}

/** Refuse to share a running localnet; on a TTY, offer to kill it first. */
async function ensureNoLocalnetRunning(): Promise<void> {
    if (!(await reachable(LOCALNET_URL))) return;
    if (!process.stdin.isTTY) {
        throw new Error(`A localnet is already running at ${LOCALNET_URL}. Shut it down, or re-run in a terminal to be prompted.`);
    }
    const choice = await promptKillExistingLocalnet();
    if (choice === 'timeout') throw new Error(`No answer within 10 s while a localnet is running at ${LOCALNET_URL}.`);
    if (choice === 'no') throw new Error('Declined to shut down the existing localnet; aborting.');
    if (process.platform === 'win32') throw new Error('Cannot free the localnet ports automatically on Windows.');
    for (const url of [LOCALNET_URL, FAUCET_URL]) {
        const u = new URL(url);
        await killListeners(u.port ? Number(u.port) : 80);
    }
    await waitFor('existing localnet stopped', async () => !(await localnetHealthy()), 30_000, 500);
}

export async function startLocalnet(): Promise<ChildProcess> {
    await ensureNoLocalnetRunning();
    const proc = spawn('aptos', ['node', 'run-local-testnet', '--with-faucet', '--force-restart', '--assume-yes'], {
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    proc.stdout?.on('data', (d: Buffer) => process.stdout.write(`  [localnet] ${d}`));
    proc.stderr?.on('data', (d: Buffer) => process.stderr.write(`  [localnet] ${d}`));
    await waitFor('localnet healthy', localnetHealthy, 60_000, 1_000);
    return proc;
}
