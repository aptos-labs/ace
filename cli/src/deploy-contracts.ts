// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Publishing the ACE Move packages with the aptos CLI.
 *
 * - The core (`contracts/core`, named address `ace_core`) is published once, at the operator's
 *   account.
 * - A version is the packages in `VERSION_PACKAGES`, published in that order at a resource
 *   account X with the deployer's key (`--sender-account X`). `network` comes last: its
 *   `init_module` takes X's signer capability, which zeroes X's authentication key.
 *
 * Named addresses are passed with `--named-addresses`; the `Move.toml` files keep their `_`
 * placeholders. Packages are published from a scratch copy of `contracts/` whose `Move.toml`
 * `version` lines carry the release version and which end with a `# ace-build:` comment naming
 * the build tools. Each package's manifest (its `Move.toml`) is stored on chain, so
 * `ace version vet` can show both.
 */

import { spawn } from 'child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fileURLToPath } from 'url';

import type { Account } from '@aptos-labs/ts-sdk';

/** `<repo>` — two levels above this file in source (`cli/src`) and in the bundled CLI (`cli/dist`). */
export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
export const CONTRACTS_ROOT = path.join(REPO_ROOT, 'contracts');

export const CORE_PACKAGE = 'core';

/** The packages of a version, in publish order (each after its dependencies; `network` last). */
export const VERSION_PACKAGES: readonly string[] = [
    'pke',
    'worker_config',
    'secret-usage',
    'pq-vss',
    'pq-dkg',
    'pq-dkr',
    'epoch-change',
    'voting',
    'network',
];

/** `--named-addresses` for a version package (packages ignore names they do not use). */
export function versionNamedAddresses(a: { version: string; core: string; deployer: string }): string {
    return `ace=${a.version},ace_core=${a.core},deployer=${a.deployer}`;
}

export function coreNamedAddresses(core: string): string {
    return `ace_core=${core}`;
}

export type Scratch = { root: string; contractsDir: string };

function rewriteManifests(contractsDir: string, edit: (text: string) => string): void {
    for (const pkg of [CORE_PACKAGE, ...VERSION_PACKAGES]) {
        const file = path.join(contractsDir, pkg, 'Move.toml');
        writeFileSync(file, edit(readFileSync(file, 'utf8')), 'utf8');
    }
}

/**
 * Copy the core and version packages (without `build/` outputs) to a temp dir. With
 * `versionStr`, the package `version = "..."` line of each `Move.toml` is set to it; with
 * `buildNote`, each `Move.toml` ends with `# ace-build: <buildNote>`.
 */
export function prepareScratch(opts: { versionStr?: string; buildNote?: string } = {}): Scratch {
    const root = mkdtempSync(path.join(os.tmpdir(), 'ace-contracts-'));
    const contractsDir = path.join(root, 'contracts');
    for (const pkg of [CORE_PACKAGE, ...VERSION_PACKAGES]) {
        cpSync(path.join(CONTRACTS_ROOT, pkg), path.join(contractsDir, pkg), {
            recursive: true,
            filter: (src) => path.basename(src) !== 'build',
        });
    }
    const versionLine = /^(\s*version\s*=\s*)"[^"]*"/m;
    if (opts.versionStr) rewriteManifests(contractsDir, t => t.replace(versionLine, `$1"${opts.versionStr}"`));
    if (opts.buildNote) rewriteManifests(contractsDir, t => `${t.trimEnd()}\n\n# ace-build: ${opts.buildNote}\n`);
    return { root, contractsDir };
}

export function removeScratch(scratch: Scratch): void {
    rmSync(scratch.root, { recursive: true, force: true });
}

/**
 * Run the aptos CLI. With `capture`, its output is collected (and returned) instead of shown;
 * a non-zero exit throws with the tail of its output.
 */
export function runAptos(args: string[], opts: { capture?: boolean } = {}): Promise<string> {
    return new Promise((resolve, reject) => {
        const child = spawn('aptos', args, { stdio: opts.capture ? ['ignore', 'pipe', 'pipe'] : 'inherit' });
        let out = '';
        child.stdout?.on('data', (b: Buffer) => { out += b.toString(); });
        child.stderr?.on('data', (b: Buffer) => { out += b.toString(); });
        child.once('error', reject);
        child.once('close', (code, signal) => {
            if (code === 0) return resolve(out);
            const tail = out.trim().split('\n').slice(-15).join('\n');
            reject(new Error(`aptos ${args.slice(0, 2).join(' ')} exited with code ${code}${signal ? ` (signal ${signal})` : ''}${tail ? `\n${tail}` : ''}`));
        });
    });
}

/** `aptos --version`, e.g. `aptos 9.5.1`. */
export async function aptosCliVersion(): Promise<string> {
    return (await runAptos(['--version'], { capture: true })).trim();
}

/** `aptos move publish` of one package; `senderAccount` publishes at another account (a resource account). */
export async function publishPackage(args: {
    packageDir: string;
    privateKeyHex: string;
    rpcUrl: string;
    namedAddresses: string;
    senderAccount?: string;
}): Promise<void> {
    const cli = [
        'move', 'publish',
        '--package-dir', args.packageDir,
        '--named-addresses', args.namedAddresses,
        ...(args.senderAccount ? ['--sender-account', args.senderAccount] : []),
        '--private-key', `0x${args.privateKeyHex}`,
        '--url', args.rpcUrl,
        '--assume-yes',
        '--skip-fetch-latest-git-deps',
    ];
    const shown = cli.map((a, i) => (cli[i - 1] === '--private-key' ? '<REDACTED>' : a));
    console.log(`  $ aptos ${shown.join(' ')}`);
    await runAptos(cli);
}

/** Hex (no `0x`) for an Ed25519-backed `Account`. */
export function ed25519PrivateKeyHex(account: Account): string {
    if (!('privateKey' in account)) {
        throw new Error('Ed25519-backed Account required (e.g. from generate() or fromPrivateKey())');
    }
    const pk = (account as unknown as { privateKey: { toUint8Array(): Uint8Array } }).privateKey;
    return Buffer.from(pk.toUint8Array()).toString('hex');
}
