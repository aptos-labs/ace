// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { spawn, type ChildProcess } from 'child_process';

/** Run `cmd args` (inheriting stdio); resolves on exit code 0, rejects otherwise. */
export function runCommand(cmd: string, args: string[], cwd?: string): Promise<void> {
    console.log(`  $ ${cmd} ${args.join(' ')}`);
    return new Promise((resolve, reject) => {
        const child = spawn(cmd, args, { cwd, stdio: 'inherit' });
        child.once('error', reject);
        child.once('close', (code, signal) => {
            if (code === 0) resolve();
            else reject(new Error(`${cmd} ${args[0] ?? ''} exited with code ${code}${signal ? ` (signal ${signal})` : ''}`));
        });
    });
}

export function log(msg: string): void {
    console.log(`[${new Date().toISOString()}] ${msg}`);
}

/** Print a scenario step header. */
export function step(n: string | number, msg: string): void {
    console.log(`\nStep ${n}: ${msg}`);
}

export function assert(condition: boolean, msg: string): asserts condition {
    if (!condition) throw new Error(`Assertion failed: ${msg}`);
}

export function sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Poll `checkFn` until it returns true. Throws `Timeout waiting for: <label>` after `timeoutMs`.
 * An exception thrown by `checkFn` ends the wait (use it to fail fast).
 */
export async function waitFor(
    label: string,
    checkFn: () => Promise<boolean>,
    timeoutMs = 30_000,
    intervalMs = 1_000,
): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (await checkFn()) return;
        await sleep(intervalMs);
    }
    throw new Error(`Timeout waiting for: ${label} (${Math.round(timeoutMs / 1000)} s)`);
}

export const hex = (b: Uint8Array): string => `0x${Buffer.from(b).toString('hex')}`;

export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
    return Buffer.from(a).equals(Buffer.from(b));
}

/** SIGTERM every node process and the localnet. Safe to call from a `finally` block. */
export function cleanupScenario(processes: ChildProcess[], localnetProc: ChildProcess | undefined): void {
    console.log('\nCleaning up node processes...');
    for (const proc of processes) proc.kill('SIGTERM');
    if (localnetProc) {
        console.log('Stopping localnet...');
        localnetProc.kill('SIGTERM');
    }
}

/** Run a scenario body; exit 0 on success, 1 on failure, after `cleanup` in either case. */
export async function runScenario(body: () => Promise<void>, cleanup: () => void): Promise<never> {
    let exitCode = 0;
    try {
        await body();
    } catch (err) {
        console.error('\nTest failed:', err);
        exitCode = 1;
    } finally {
        cleanup();
    }
    process.exit(exitCode);
}
