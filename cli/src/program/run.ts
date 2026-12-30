// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { formatError } from '../format-error.js';

export function exitOnError(e: unknown): never {
    if ((e as { name?: string })?.name === 'ExitPromptError') process.exit(0);
    process.stderr.write(`\nError: ${formatError(e)}\n`);
    process.exit(1);
}

/** A commander action that reports any error and exits 1. */
export function action<A extends unknown[]>(fn: (...args: A) => unknown): (...args: A) => Promise<void> {
    return async (...args: A) => {
        try {
            await fn(...args);
        } catch (e) {
            exitOnError(e);
        }
    };
}

/** `alias ?? --account`, required. */
export function aliasOrAccount(alias: string | undefined, opts: { account?: string }): string {
    const key = alias ?? opts.account;
    if (!key) throw new Error('Provide an alias or --account <addr>');
    return key;
}

export async function withConsoleLogToStderr<T>(fn: () => Promise<T>): Promise<T> {
    const originalLog = console.log;
    console.log = (...args: unknown[]) => console.error(...args);
    try {
        return await fn();
    } finally {
        console.log = originalLog;
    }
}
