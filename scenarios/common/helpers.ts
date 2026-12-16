// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import * as ace from '@aptos-labs/ace-sdk';
import { Result } from '@aptos-labs/ace-sdk';
import { Account, AccountAddress, Aptos, AptosConfig, Deserializer, Ed25519PrivateKey, Network, Serializer } from '@aptos-labs/ts-sdk';
import { execFile, spawn, type ChildProcess } from 'child_process';
import * as readline from 'readline';
import {
    cpSync,
    existsSync,
    mkdtempSync,
    readFileSync,
    readdirSync,
    rmSync,
    writeFileSync,
} from 'fs';
import * as os from 'os';
import * as path from 'path';

import { ADMIN_PLACEHOLDER_FOR_MOVE_TOML, LOCALNET_URL, FAUCET_URL, REPO_ROOT } from './config';

export function log(msg: string): void { console.log(`[${new Date().toISOString()}] ${msg}`); }

/** Standard scenario shutdown: SIGTERM every worker process and the localnet
 *  process, with a log line each. Safe to call from a `finally` block — no-ops
 *  if either side never started. Every access-failure-style scenario ends
 *  this way; keep them DRY. */
export function cleanupScenario(workers: ChildProcess[], localnetProc: ChildProcess | null): void {
    console.log('\nCleaning up worker processes...');
    for (const proc of workers) proc.kill('SIGTERM');
    if (localnetProc) {
        console.log('Stopping localnet...');
        localnetProc.kill('SIGTERM');
    }
}

/** Fixed key material used by every access-failure scenario. Matches what
 *  `test-access-failures.ts` / `test-access-failures-keyless.ts` /
 *  `test-access-failures-federated-keyless.ts` independently hard-coded
 *  before [`setupBaseAceActors`] existed (admin = 0x111…1, alice seed 100,
 *  charlie seed 50). Bob is *not* covered here because his identity varies
 *  per scenario (KeylessAccount vs SingleKeyAccount vs bare Ed25519). */
const ADMIN_PRIVATE_KEY_HEX = '0x1111111111111111111111111111111111111111111111111111111111111111';
const ALICE_KEY_SEED = 100;
const CHARLIE_KEY_SEED = 50;

function ed25519KeyFromSeed(seed: number): Ed25519PrivateKey {
    return new Ed25519PrivateKey(Buffer.from(new Uint8Array(32).map((_, i) => i + seed)));
}

/** The Bob-less base actors every access-failure scenario funds: the dapp
 *  admin (also publishes contracts), Alice (data owner / blob registrar),
 *  Charlie (non-allowlisted reader, used in Step B). */
export interface BaseAceActors {
    admin: Account;
    /** Admin's long-form `0x…` address — qualifies Move function calls. */
    adminAddr: string;
    /** Admin's private-key hex — needed for the contract-publish CLI. */
    adminKeyHex: string;
    alice: Account;
    /** NOT on any allowlist. */
    charlie: Account;
}

/** Builds and funds [`BaseAceActors`] using the canonical fixture seeds. */
export async function setupBaseAceActors(): Promise<BaseAceActors> {
    const admin = Account.fromPrivateKey({ privateKey: new Ed25519PrivateKey(ADMIN_PRIVATE_KEY_HEX) });
    const adminAddr = admin.accountAddress.toStringLong();
    const adminKeyHex = Buffer.from(admin.privateKey.toUint8Array()).toString('hex');
    const alice = Account.fromPrivateKey({ privateKey: ed25519KeyFromSeed(ALICE_KEY_SEED) });
    const charlie = Account.fromPrivateKey({ privateKey: ed25519KeyFromSeed(CHARLIE_KEY_SEED) });
    await Promise.all([
        fundAccount(admin.accountAddress),
        fundAccount(alice.accountAddress),
        fundAccount(charlie.accountAddress),
    ]);
    return { admin, adminAddr, adminKeyHex, alice, charlie };
}

export function assert(condition: boolean, msg: string) {
    if (!condition) throw new Error(`Assertion failed: ${msg}`);
}

export function sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
}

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
    throw new Error(`Timeout waiting for: ${label}`);
}

export function createAptos(): Aptos {
    return new Aptos(new AptosConfig({
        network: Network.CUSTOM,
        fullnode: LOCALNET_URL,
        faucet: FAUCET_URL,
    }));
}

function spawnExitZero(cmd: string, args: string[], label: string): Promise<void> {
    return new Promise((resolve, reject) => {
        const child = spawn(cmd, args, { stdio: 'inherit' });
        child.once('error', reject);
        child.once('close', (code, signal) => {
            if (code === 0) {
                resolve();
            } else {
                reject(
                    new Error(
                        `${label} exited with code ${code}${signal ? ` (signal ${signal})` : ''}`,
                    ),
                );
            }
        });
    });
}

export type ContractsPublishScratch = {
    /** Temp root; delete entire tree when done. */
    tmpRoot: string;
    /** Copy of `contractsRoot` with `Move.toml` admin placeholder patched to the real address. */
    contractsDir: string;
};

function patchMoveTomlAdminPlaceholders(contractsDir: string, adminAddressStr: string): void {
    const ph = ADMIN_PLACEHOLDER_FOR_MOVE_TOML;
    const walk = (dir: string): void => {
        for (const ent of readdirSync(dir, { withFileTypes: true })) {
            const full = path.join(dir, ent.name);
            if (ent.isDirectory()) {
                walk(full);
            } else if (ent.name === 'Move.toml') {
                const text = readFileSync(full, 'utf8');
                if (!text.includes(ph)) continue;
                writeFileSync(full, text.replaceAll(ph, adminAddressStr), 'utf8');
            }
        }
    };
    walk(contractsDir);
}

/**
 * Copy `contractsRoot` into a temp directory and replace {@link ADMIN_PLACEHOLDER_FOR_MOVE_TOML} in every `Move.toml`.
 */
export function prepareContractsPublishScratch(contractsRoot: string, adminAddressStr: string): ContractsPublishScratch {
    const tmpRoot = mkdtempSync(path.join(os.tmpdir(), 'ace-contracts-'));
    const contractsDir = path.join(tmpRoot, 'publish-root');
    cpSync(contractsRoot, contractsDir, { recursive: true });
    patchMoveTomlAdminPlaceholders(contractsDir, adminAddressStr);
    return { tmpRoot, contractsDir };
}

export function rmContractsPublishScratch(scratch: ContractsPublishScratch): void {
    rmSync(scratch.tmpRoot, { recursive: true, force: true });
}

export async function publishMovePackage(packageDir: string, privateKeyHex: string, rpcUrl = LOCALNET_URL): Promise<void> {
    const args = [
        'move',
        'publish',
        '--package-dir',
        packageDir,
        '--private-key',
        `0x${privateKeyHex}`,
        '--url',
        rpcUrl,
        '--assume-yes',
        '--skip-fetch-latest-git-deps',
    ];
    console.log(`  $ aptos ${args.join(' ')}`);
    await spawnExitZero('aptos', args, 'aptos move publish');
}

/** Hex (no `0x`) for an Ed25519-backed `Account` (e.g. `generate()` / `fromPrivateKey`). */
export function ed25519PrivateKeyHex(account: Account): string {
    if (!('privateKey' in account)) {
        throw new Error('deployContracts requires an Ed25519-backed Account (e.g. from generate() or fromPrivateKey())');
    }
    const pk = account.privateKey as { toUint8Array(): Uint8Array };
    return Buffer.from(pk.toUint8Array()).toString('hex');
}

/**
 * Publish Move packages under `REPO_ROOT/contracts/<folder>` in order (one `aptos move publish` per folder).
 * The `network` package depends on `epoch-change`; publish `epoch-change` before `network`.
 */
export type DeployContractsOptions = {
    rpcUrl?: string;
    enableVssIssue154FixFlag?: boolean;
};

export async function deployContracts(
    adminAccount: Account,
    packageFolders: string[],
    options: string | DeployContractsOptions = LOCALNET_URL,
): Promise<void> {
    const rpcUrl = typeof options === 'string' ? options : options.rpcUrl ?? LOCALNET_URL;
    const shouldEnableVssIssue154FixFlag = typeof options === 'string'
        ? true
        : options.enableVssIssue154FixFlag ?? true;
    const adminAddr = adminAccount.accountAddress.toStringLong();
    const adminKeyHex = ed25519PrivateKeyHex(adminAccount);
    const scratch = prepareContractsPublishScratch(path.join(REPO_ROOT, 'contracts'), adminAddr);
    try {
        for (const folder of packageFolders) {
            const packageDir = path.join(scratch.contractsDir, folder);
            if (!existsSync(path.join(packageDir, 'Move.toml'))) {
                throw new Error(`missing Move package at ${packageDir}`);
            }
            await publishMovePackage(packageDir, adminKeyHex, rpcUrl);
        }
        if (shouldEnableVssIssue154FixFlag && packageFolders.includes('vss')) {
            await enableVssIssue154FixFlag(adminAccount, adminAddr, rpcUrl);
        }
    } finally {
        rmContractsPublishScratch(scratch);
    }
}

export async function enableVssIssue154FixFlag(
    adminAccount: Account,
    aceContract = adminAccount.accountAddress.toStringLong(),
    rpcUrl = LOCALNET_URL,
): Promise<void> {
    log('Enable VSS Issue154FixFlag.');
    assertTxnSuccess(
        await submitTxn({
            signer: adminAccount,
            entryFunction: `${aceContract}::vss::update_issue154_fix_flag` as `${string}::${string}::${string}`,
            args: [true],
            rpcUrl,
        }),
        'vss::update_issue154_fix_flag',
    );
}

export async function fundAccount(address: AccountAddress): Promise<void> {
    const aptos = createAptos();
    // Call the faucet directly so we can wait on the REST API (no indexer needed).
    const resp = await fetch(
        `${FAUCET_URL}/mint?amount=100000000000&address=${address.toStringLong()}`,
        { method: 'POST' },
    );
    if (!resp.ok) throw new Error(`Faucet error: ${resp.status} ${await resp.text()}`);
    const hashes = (await resp.json()) as string[];
    for (const hash of hashes) {
        await aptos.waitForTransaction({ transactionHash: hash });
    }
}

const KEEP_FUNDED_THRESHOLD = 500_000_000n;     // 5 APT — top up below this
const KEEP_FUNDED_TOPUP    = 10_000_000_000n;   // 100 APT per top-up

/**
 * Starts a background interval that tops up each address via the faucet
 * whenever its balance drops below the threshold. Returns a cancel function.
 */
export function keepFunded(addresses: AccountAddress[], intervalMs = 60_000): () => void {
    const aptos = createAptos();
    let cancelled = false;

    async function tick() {
        if (cancelled) return;
        for (const addr of addresses) {
            try {
                const [{ coin: { value } }] = await aptos.getAccountCoinsData({
                    accountAddress: addr,
                    options: { where: { asset_type: { _eq: '0x1::aptos_coin::AptosCoin' } } },
                }) as any;
                if (BigInt(value) < KEEP_FUNDED_THRESHOLD) {
                    await fetch(`${FAUCET_URL}/mint?amount=${KEEP_FUNDED_TOPUP}&address=${addr.toStringLong()}`, { method: 'POST' });
                    log(`keepFunded: topped up ${addr.toStringLong().slice(0, 10)}...`);
                }
            } catch {
                // non-fatal — try again next tick
            }
        }
        if (!cancelled) setTimeout(tick, intervalMs);
    }

    setTimeout(tick, intervalMs);
    return () => { cancelled = true; };
}

export async function callView(aptos: Aptos, contractAddr: string, mod: string, fn: string, extraArgs: any[]): Promise<any[]> {
    return aptos.view({
        payload: {
            function: `${contractAddr}::${mod}::${fn}` as `${string}::${string}::${string}`,
            typeArguments: [],
            functionArguments: [contractAddr, ...extraArgs],
        },
    });
}

/**
 * Aptos returns event types with leading zeros stripped from the address
 * (e.g. "0xe3...::dkg::SessionCreated" instead of "0x0e3...::dkg::SessionCreated").
 * Comparing raw strings randomly fails when the contract address happens to start
 * with a 0x0_ digit (1/16 chance per fresh deploy). Normalize both sides to the
 * canonical 64-hex-char form before comparing.
 */
export function normalizeEventType(t: string): string {
    const m = t.match(/^(0x[0-9a-fA-F]+)(::.*)$/);
    if (!m) return t;
    return `0x${m[1]!.slice(2).padStart(64, '0').toLowerCase()}${m[2]}`;
}

export class CommittedTxnSuccess {
    readonly transactionHash: string;
    readonly events: any[];

    constructor(transactionHash: string, events: any[]) {
        this.transactionHash = transactionHash;
        this.events = events;
    }

    /** Find an event by fully-qualified type, normalizing addresses to handle leading-zero stripping. */
    findEvent(type: string): any | undefined {
        const want = normalizeEventType(type);
        return this.events.find(e => normalizeEventType(String(e?.type ?? '')) === want);
    }
}

export class CommittedTxnAbort {
    readonly transactionHash: string;
    readonly abortCode: number;
    readonly vmStatus: string;

    constructor(transactionHash: string, abortCode: number, vmStatus: string) {
        this.transactionHash = transactionHash;
        this.abortCode = abortCode;
        this.vmStatus = vmStatus;
    }
}

export class CommittedTxn {
    readonly succeeded: boolean;
    readonly inner: any;
    
    constructor(succeeded: boolean, inner: any) {
        this.succeeded = succeeded;
        this.inner = inner;
    }

    asSuccessOrThrow(): CommittedTxnSuccess {
        if (!this.succeeded) {
            throw new Error(`Committed transaction failed: ${this.inner}`);
        }
        return this.inner as CommittedTxnSuccess;
    }

    asAbortOrThrow(): CommittedTxnAbort {
        if (this.succeeded) {
            throw new Error(`Committed transaction succeeded: ${this.inner}`);
        }
        return this.inner as CommittedTxnAbort;
    }
}

/** Parse Move abort code from `vm_status` tail (`...: 0xN` or `...: N`). */
function parseMoveAbortCode(vmStatus: string): number | undefined {
    const m = vmStatus.match(/:\s*(0x[0-9a-fA-F]+|\d+)\s*$/);
    if (!m) return undefined;
    const s = m[1]!;
    return s.startsWith('0x') ? parseInt(s.slice(2), 16) : parseInt(s, 10);
}

/**
 * Submit an entry function against {@link createAptos} (localnet). Returns {@link Result} with
 * infrastructure errors, or Ok({@link CommittedTxn}) when the txn is committed (success or Move abort).
 */
export async function submitTxn(
    {
        signer,
        entryFunction,
        args,
        rpcUrl = LOCALNET_URL,
        awaitEventType,
    }: {
        signer: Account,
        entryFunction: `${string}::${string}::${string}`,
        args: any[],
        rpcUrl?: string,
        /**
         * Optional fully-qualified event type (e.g. "0xabc::dkg::SessionCreated"). When
         * set, after the txn commits we poll `getTransactionByHash` until at least one
         * event of this type appears, or 5 s elapses. Use this when the test depends on
         * a specific user-emitted event being present in the response — the node can
         * return a committed txn whose `events` array already contains framework events
         * (FeeStatement, etc.) before user events are fully indexed.
         */
        awaitEventType?: string,
    }
): Promise<Result<CommittedTxn>> {
    return Result.captureAsync({
        recordsExecutionTimeMs: false,
        task: async () => {
            const aptos = new Aptos(new AptosConfig({ network: Network.CUSTOM, fullnode: rpcUrl }));
            const txn = await aptos.transaction.build.simple({
                sender: signer.accountAddress,
                data: {
                    function: entryFunction,
                    typeArguments: [],
                    functionArguments: args,
                },
                options: { replayProtectionNonce: BigInt(Date.now()) },
            });
            const pending = await aptos.signAndSubmitTransaction({ signer, transaction: txn });
            const hash = pending.hash;
            let waited = await aptos.waitForTransaction({ transactionHash: hash }) as Record<string, unknown>;
            // The node sometimes returns a committed transaction before its events are
            // fully indexed (race condition, more common on slow CI runners).
            // Retry at 500 ms intervals for up to 5 s total.
            const eventsArray = (w: Record<string, unknown>) =>
                ((w.events as { type?: string }[] | undefined) ?? []);
            const wantNormalized = awaitEventType ? normalizeEventType(awaitEventType) : undefined;
            const ready = wantNormalized
                ? (w: Record<string, unknown>) => eventsArray(w).some(e => normalizeEventType(String(e?.type ?? '')) === wantNormalized)
                : (w: Record<string, unknown>) => eventsArray(w).length > 0;
            // Up to 60 s for CI runners where event indexing can lag well past 30 s.
            // The polling itself is cheap (one HTTP GET per iteration) and exits early
            // once the awaited event appears, so this is just a generous safety net.
            for (let i = 0; i < 120 && !ready(waited); i++) {
                await new Promise(r => setTimeout(r, 500));
                waited = await aptos.getTransactionByHash({ transactionHash: hash }) as Record<string, unknown>;
            }
            if (awaitEventType && !ready(waited)) {
                // Surface enough context to triage CI flakes that have exhausted the budget.
                const got = (waited.events as { type?: string }[] | undefined) ?? [];
                console.warn(
                    `submitTxn: awaitEventType=${awaitEventType} not seen after 60 s for ` +
                    `${entryFunction} hash=${hash}; saw event types: ` +
                    JSON.stringify(got.map(e => e?.type)),
                );
            }
            const events = (waited.events as unknown[]) ?? [];
            const success = waited.success as boolean;
            const vmStatus = String(waited.vm_status ?? '');
            if (!success) {
                const parsed = parseMoveAbortCode(vmStatus);
                return new CommittedTxn(
                    false,
                    new CommittedTxnAbort(hash, parsed ?? 0, vmStatus),
                );
            }
            return new CommittedTxn(true, new CommittedTxnSuccess(hash, events));
        },
    });
}

/** Throws if the txn failed to commit, or committed with a Move abort. */
export function assertTxnSuccess(result: Result<CommittedTxn>, label: string): CommittedTxnSuccess {
    if (!result.isOk) {
        throw new Error(`${label}: ${result.errValue}`);
    }
    const v = result.okValue!;
    if (!v.succeeded) {
        const a = v.asAbortOrThrow();
        throw new Error(`${label}: Move abort code=${a.abortCode} vm_status=${a.vmStatus}`);
    }
    return v.asSuccessOrThrow();
}

function urlPort(urlStr: string): number {
    const u = new URL(urlStr);
    return u.port ? Number(u.port) : u.protocol === 'https:' ? 443 : 80;
}

/** True when REST and faucet both respond OK (same notion of "healthy" as wait in startLocalnet). */
async function localnetAndFaucetReachable(): Promise<boolean> {
    try {
        const [rpc, faucet] = await Promise.all([
            fetch(LOCALNET_URL, { signal: AbortSignal.timeout(1000) }),
            fetch(`${FAUCET_URL}/`, { signal: AbortSignal.timeout(1000) }),
        ]);
        return rpc.ok && faucet.ok;
    } catch {
        return false;
    }
}

/**
 * Prompts on a TTY: whether to kill the existing localnet. Resolves after one line of input or 10s with no complete line.
 */
function promptKillExistingLocalnet(): Promise<'yes' | 'no' | 'timeout'> {
    return new Promise(resolve => {
        const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
        const q =
            `A localnet appears to be running at ${LOCALNET_URL}.\n` +
            `Kill it and start a fresh one? [y/N] `;
        let settled = false;
        const finish = (v: 'yes' | 'no' | 'timeout') => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            rl.close();
            resolve(v);
        };
        const timer = setTimeout(() => finish('timeout'), 10_000);
        rl.question(q, answer => {
            const a = answer.trim().toLowerCase();
            if (a === 'y' || a === 'yes') finish('yes');
            else finish('no');
        });
    });
}

function lsofListeningPids(port: number): Promise<number[]> {
    return new Promise(resolve => {
        execFile(
            'lsof',
            ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN', '-t'],
            { encoding: 'utf8' },
            (err, stdout) => {
                if (err) {
                    resolve([]);
                    return;
                }
                const pids = stdout
                    .trim()
                    .split('\n')
                    .filter(Boolean)
                    .map(s => Number(s))
                    .filter(n => !Number.isNaN(n));
                resolve([...new Set(pids)]);
            },
        );
    });
}

async function killListenersOnPort(port: number): Promise<void> {
    const tryKill = async (signal: NodeJS.Signals) => {
        const pids = await lsofListeningPids(port);
        for (const pid of pids) {
            try {
                process.kill(pid, signal);
            } catch {
                // ESRCH or EPERM — ignore
            }
        }
    };
    await tryKill('SIGTERM');
    await sleep(500);
    await tryKill('SIGKILL');
}

async function killExistingLocalnetListeners(): Promise<void> {
    if (process.platform === 'win32') {
        throw new Error(
            'Cannot automatically free localnet ports on Windows. Stop the process using the REST/faucet ports, then retry.',
        );
    }
    const restPort = urlPort(LOCALNET_URL);
    const faucetPort = urlPort(FAUCET_URL);
    await killListenersOnPort(restPort);
    await killListenersOnPort(faucetPort);
}

export async function startLocalnet(): Promise<ChildProcess> {
    const localnetAlreadyUp = await (async () => {
        try {
            const r = await fetch(LOCALNET_URL, { signal: AbortSignal.timeout(1000) });
            return r.ok;
        } catch {
            return false;
        }
    })();
    if (localnetAlreadyUp) {
        if (!process.stdin.isTTY) {
            throw new Error(
                `A localnet is already running at ${LOCALNET_URL}.\n` +
                    `Please shut it down before running this test, or re-run in a terminal to be prompted to kill it.\n` +
                    `Interactive confirmation requires a TTY stdin.`,
            );
        }
        const choice = await promptKillExistingLocalnet();
        if (choice === 'timeout') {
            throw new Error(
                `No response within 10 seconds while a localnet is still running at ${LOCALNET_URL}.\n` +
                    `Please shut it down before running this test.`,
            );
        }
        if (choice === 'no') {
            throw new Error('Declined to shut down the existing localnet; aborting.');
        }
        await killExistingLocalnetListeners();
        await waitFor(
            'existing localnet stopped',
            async () => !(await localnetAndFaucetReachable()),
            30_000,
            500,
        );
    }

    const localnetProc = spawn(
        'aptos',
        ['node', 'run-local-testnet', '--with-faucet', '--force-restart', '--assume-yes'],
        { stdio: ['ignore', 'pipe', 'pipe'] },
    );
    localnetProc.stdout?.on('data', (d: Buffer) => process.stdout.write(`  [localnet] ${d}`));
    localnetProc.stderr?.on('data', (d: Buffer) => process.stderr.write(`  [localnet] ${d}`));

    await waitFor(
        'localnet healthy',
        async () => {
            try {
                const [rpc, faucet] = await Promise.all([
                    fetch(LOCALNET_URL, { signal: AbortSignal.timeout(1000) }),
                    fetch(`${FAUCET_URL}/`, { signal: AbortSignal.timeout(1000) }),
                ]);
                return rpc.ok && faucet.ok;
            } catch {
                return false;
            }
        },
        60_000,
        1_000,
    );

    return localnetProc;
}

export async function getVssSession(aceContractAddr: AccountAddress, sessionAddr: AccountAddress): Promise<Result<ace.vss.Session>> {
    return Result.captureAsync({
        recordsExecutionTimeMs: false,
        task: async () => {
            const aptos = createAptos();
            const [hexBytes] = await aptos.view({
                payload: {
                    function: `${aceContractAddr.toStringLong()}::vss::get_session_bcs` as `${string}::${string}::${string}`,
                    typeArguments: [],
                    functionArguments: [sessionAddr.toStringLong()],
                },
            });
            const bytes = new Uint8Array(Buffer.from((hexBytes as string).replace(/^0x/, ''), 'hex'));
            return ace.vss.Session.fromBytes(bytes).unwrapOrThrow('Failed to parse session.');
        },
    });
}

function accountAddressString(addr: AccountAddress | string): string {
    return typeof addr === 'string' ? AccountAddress.fromString(addr).toStringLong() : addr.toStringLong();
}

function decodeVssIssue154FixFlag(featureConfigsBcs: Uint8Array): boolean {
    const deserializer = new Deserializer(featureConfigsBcs);
    const itemCount = deserializer.deserializeUleb128AsU32();
    for (let i = 0; i < itemCount; i++) {
        const optionLen = deserializer.deserializeUleb128AsU32();
        if (optionLen === 0) continue;
        if (optionLen !== 1) {
            throw new Error(`invalid FeatureConfig option length ${optionLen} at index ${i}`);
        }
        const variant = deserializer.deserializeUleb128AsU32();
        if (i === 0 && variant === 0) {
            if (deserializer.remaining() !== 0) throw new Error('trailing feature config bytes');
            return true;
        }
    }
    if (deserializer.remaining() !== 0) throw new Error('trailing feature config bytes');
    return false;
}

export async function getVssIssue154FixFlag(
    aceContractAddr: AccountAddress | string,
    configAddr: AccountAddress | string,
): Promise<Result<boolean>> {
    return Result.captureAsync({
        recordsExecutionTimeMs: false,
        task: async () => {
            const aptos = createAptos();
            const [hexBytes] = await aptos.view({
                payload: {
                    function: `${accountAddressString(aceContractAddr)}::vss::feature_configs_bcs` as `${string}::${string}::${string}`,
                    typeArguments: [],
                    functionArguments: [accountAddressString(configAddr)],
                },
            });
            const bytes = new Uint8Array(Buffer.from((hexBytes as string).replace(/^0x/, ''), 'hex'));
            return decodeVssIssue154FixFlag(bytes);
        },
    });
}

export async function getDKGSession(aceContractAddr: AccountAddress, sessionAddr: AccountAddress): Promise<Result<ace.dkg.Session>> {
    return Result.captureAsync({
        recordsExecutionTimeMs: false,
        task: async () => {
            const aptos = createAptos();
            const [hexBytes] = await aptos.view({
                payload: {
                    function: `${aceContractAddr.toStringLong()}::dkg::get_session_bcs` as `${string}::${string}::${string}`,
                    typeArguments: [],
                    functionArguments: [sessionAddr.toStringLong()],
                },
            });
            const bytes = new Uint8Array(Buffer.from((hexBytes as string).replace(/^0x/, ''), 'hex'));
            return ace.dkg.Session.fromBytes(bytes).unwrapOrThrow('Failed to parse DKG session.');
        },
    });
}

export async function getNetworkState(aceContractAddr: AccountAddress, rpcUrl = LOCALNET_URL): Promise<Result<ace.network.State>> {
    return Result.captureAsync({
        recordsExecutionTimeMs: false,
        task: async () => {
            const aptos = new Aptos(new AptosConfig({ network: Network.CUSTOM, fullnode: rpcUrl }));
            const [hexBytes] = await aptos.view({
                payload: {
                    function: `${aceContractAddr.toStringLong()}::network::state_view_v0_bcs` as `${string}::${string}::${string}`,
                    typeArguments: [],
                    functionArguments: [],
                },
            });
            const bytes = new Uint8Array(Buffer.from((hexBytes as string).replace(/^0x/, ''), 'hex'));
            return ace.network.State.fromBytes(bytes).unwrapOrThrow('Failed to parse network State.');
        },
    });
}

export async function getDKRSession(aceContractAddr: AccountAddress, sessionAddr: AccountAddress): Promise<Result<ace.dkr.Session>> {
    return Result.captureAsync({
        recordsExecutionTimeMs: false,
        task: async () => {
            const aptos = createAptos();
            const [hexBytes] = await aptos.view({
                payload: {
                    function: `${aceContractAddr.toStringLong()}::dkr::get_session_bcs` as `${string}::${string}::${string}`,
                    typeArguments: [],
                    functionArguments: [sessionAddr.toStringLong()],
                },
            });
            const bytes = new Uint8Array(Buffer.from((hexBytes as string).replace(/^0x/, ''), 'hex'));
            return ace.dkr.Session.fromBytes(bytes).unwrapOrThrow('Failed to parse DKR session.');
        },
    });
}

/**
 * v1 proposal bytes for `network::new_proposal_v1`: the BCS of `ProposedEpochConfig`'s fields in
 * order, without `threshold` (the contract derives it from the committee size).
 */
function serializeProposedEpochConfig(state: ace.network.State, override: Partial<{
    nodes: AccountAddress[];
    epochDurationMicros: bigint;
    secretsToRetain: AccountAddress[];
    newSecrets: ace.network.SecretRequest[];
    description: string;
}>): Uint8Array {
    const nodes = override.nodes ?? state.curNodes;
    const epochDurationMicros = override.epochDurationMicros ?? state.epochDurationMicros;
    const secretsToRetain = override.secretsToRetain ?? state.secrets.map(s => s.currentSession);
    const newSecrets = override.newSecrets ?? [];
    const description = override.description ?? '';

    const ser = new Serializer();
    ser.serializeU32AsUleb128(nodes.length);
    for (const node of nodes) ser.serialize(node);
    ser.serializeU64(epochDurationMicros);
    ser.serializeU32AsUleb128(secretsToRetain.length);
    for (const s of secretsToRetain) ser.serialize(s);
    ser.serializeU32AsUleb128(newSecrets.length);
    for (const request of newSecrets) {
        ser.serializeU64(request.expectedUsage);
        ser.serializeStr(request.note);
    }
    ser.serializeStr(description);
    ser.serializeU64(state.epoch);
    return ser.toUint8Array();
}

export function serializeNewSecretUsageProposal(expectedUsage: bigint, note = ''): (state: ace.network.State) => Uint8Array {
    return (state) => serializeProposedEpochConfig(state, {
        newSecrets: [new ace.network.SecretRequest(expectedUsage, note)],
    });
}

export function serializeNewSecretProposal(primitive: number, note = ''): (state: ace.network.State) => Uint8Array {
    return serializeNewSecretUsageProposal(ace.network.usageForPrimitive(primitive), note);
}

/** Same as [`serializeNewSecretProposal`] but proposes multiple new secrets
 *  in a single epoch change (ACE's `newSecrets` wire field is a list).
 *  All `primitives` get DKG'd as part of one epoch transition; faster than
 *  N sequential `serializeNewSecretProposal` proposals. */
export function serializeNewSecretsProposal(primitives: number[], note = ''): (state: ace.network.State) => Uint8Array {
    return (state) => serializeProposedEpochConfig(state, {
        newSecrets: primitives.map((primitive) =>
            new ace.network.SecretRequest(ace.network.usageForPrimitive(primitive), note),
        ),
    });
}

export function serializeCommitteeChangeProposal(nodes: AccountAddress[]): (state: ace.network.State) => Uint8Array {
    return (state) => serializeProposedEpochConfig(state, { nodes });
}

/**
 * Votes a proposal needs: n - f of the current committee of n, f = floor((n - 1) / 3)
 * (`network::proposal_quorum`).
 */
export function proposalQuorum(n: number): number {
    return n - Math.max(0, Math.floor((n - 1) / 3));
}

/** BLS threshold the contract derives for a committee of n: floor(n / 2) + 1 (`network::bls_threshold`). */
export function blsThreshold(n: number): number {
    return Math.floor(n / 2) + 1;
}

/**
 * Submit a network proposal (`new_proposal_v1`) and collect exactly the votes it needs:
 * `proposalQuorum(n)` of the current committee of n. A proposer in the committee has voted by
 * proposing.
 * - committee: accounts of current committee members, in the order they vote; pass at least
 *   the quorum (the proposer may be among them). Throws if they are too few.
 * - proposalBcs: either pre-built v1 bytes, or a builder function called with current state.
 */
export async function proposeAndApprove(
    proposer: Account,
    committee: Account[],
    aceContract: string,
    proposalBcs: Uint8Array | ((state: ace.network.State) => Uint8Array),
): Promise<void> {
    const proposerStr = proposer.accountAddress.toString();
    let bcs: Uint8Array;
    if (typeof proposalBcs === 'function') {
        const state = (await getNetworkState(AccountAddress.fromString(aceContract)))
            .unwrapOrThrow('proposeAndApprove: getNetworkState (pre-proposal) failed');
        bcs = proposalBcs(state);
    } else {
        bcs = proposalBcs;
    }
    assertTxnSuccess(
        await submitTxn({
            signer: proposer,
            entryFunction: `${aceContract}::network::new_proposal_v1`,
            args: [Array.from(bcs)],
        }),
        'new_proposal_v1',
    );

    // Read state to find the proposer's voting session address.
    const postState = (await getNetworkState(AccountAddress.fromString(aceContract)))
        .unwrapOrThrow('proposeAndApprove: getNetworkState (post-proposal) failed');
    const proposerIdx = postState.curNodes.findIndex(n => n.toStringLong() === proposerStr);
    const pv = proposerIdx >= 0 ? postState.proposals[proposerIdx] : postState.proposals[postState.proposals.length - 1];
    if (!pv) throw new Error('proposeAndApprove: proposal slot not found after new_proposal_v1');
    const votingSessionAddr = pv.votingSession.toStringLong();

    const quorum = proposalQuorum(postState.curNodes.length);
    let votes = pv.voteCount();
    for (const voter of committee) {
        if (votes >= quorum) break;
        if (pv.hasVoted(voter.accountAddress.toStringLong(), postState.curNodes)) continue;
        assertTxnSuccess(
            await submitTxn({
                signer: voter,
                entryFunction: `${aceContract}::voting::vote`,
                args: [votingSessionAddr],
            }),
            `voting::vote by ${voter.accountAddress.toStringLong()}`,
        );
        votes += 1;
    }
    if (votes < quorum) {
        throw new Error(`proposeAndApprove: ${votes} votes, the proposal needs ${quorum} (n - f of ${postState.curNodes.length})`);
    }
}
