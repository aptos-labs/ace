// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Helpers for the per-protocol scenarios (`test-pq-*-protocol`): a session of one protocol is
 * created by a transaction that lists every holder's key, and each node runs its part with its own
 * command (`network-node pq-vss-dealer | pq-vss-recipient | pq-dkg | pq-dkr-src | pq-dkr-dst |
 * pq-recon | pq-epoch-change`). There is no network, epoch change or registration around it, only
 * a core that names the admin account as the version (except for `pq-epoch-change`, which runs
 * in a deployed network: `pq-epoch-change.ts`).
 */

import { Account, AccountAddress, Serializer } from '@aptos-labs/ts-sdk';
import * as ACE from '@aptos-labs/ace-sdk';
import { randomBytes } from 'crypto';
import { type ChildProcess } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { initializeCore, publishCore, publishMovePackage } from './ace/deploy';
import { accountFromSeed, ed25519PrivateKeyHex, fundAccount, submitOk, view, type MoveFunction, type TxnOutcome } from './chain';
import { CONTRACTS_DIR, LOCALNET_URL, WORKER_BASE_PORT } from './config';
import { assert, log, waitFor } from './helpers';
import { startLocalnet } from './localnet';
import { spawnWithLog } from './network-clients';

/** One node of a protocol scenario: its account, the key its sessions list and where it serves. */
export interface ProtocolNode {
    account: Account;
    /** The node's peer port: what its protocols serve the other nodes on (`--peer-port`). */
    port: number;
    /** What the node registers as its user endpoint (nothing listens there in these scenarios). */
    userEndpoint: string;
    /** What the node registers as its peer endpoint. */
    peerEndpoint: string;
    /** The wire form of its decryption key, hex (`--pke-dk`). */
    dkHex: string;
    pk: ACE.pke.EncryptionKey;
    /** State store URL (`file://…`, a directory of its own). */
    stateStore: string;
    stateDir: string;
}

/** Where protocol processes run: the deployment's core (what every command takes) and the list of
 *  processes the scenario stops at the end. */
export interface ProtocolHost {
    core: AccountAddress;
    processes: ChildProcess[];
}

export interface ProtocolTest extends ProtocolHost {
    localnet: ChildProcess;
    /** The account the packages are published at (also the core). */
    admin: Account;
    nodes: ProtocolNode[];
}

const ENDPOINT_HOST = 'http://127.0.0.1';

function newNode(i: number): ProtocolNode {
    const seed = Uint8Array.from(randomBytes(32));
    const { encryptionKey, decryptionKey } = ACE.pke.xwing.keygenFromSeed(seed);
    const scheme = ACE.pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305;
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), `ace-protocol-node${i}-`));
    const port = WORKER_BASE_PORT + i;
    return {
        account: accountFromSeed(100 + i),
        port,
        userEndpoint: `${ENDPOINT_HOST}:${port + 1000}`,
        peerEndpoint: `${ENDPOINT_HOST}:${port}`,
        dkHex: Buffer.from(new ACE.pke.DecryptionKey(scheme, decryptionKey).toBytes()).toString('hex'),
        pk: new ACE.pke.EncryptionKey(scheme, encryptionKey),
        stateStore: `file://${stateDir}`,
        stateDir,
    };
}

/** Start a localnet, fund an admin and `numNodes` nodes, and publish `packages` (of
 *  `contracts/`, in this order) at the admin's account. */
export async function setupProtocolTest(packages: string[], numNodes: number): Promise<ProtocolTest> {
    const localnet = await startLocalnet();
    const admin = accountFromSeed(1);
    const nodes = Array.from({ length: numNodes }, (_, i) => newNode(i));
    for (const a of [admin, ...nodes.map((n) => n.account)]) await fundAccount(a.accountAddress);
    for (const pkg of packages) {
        await publishMovePackage({
            packageDir: path.join(CONTRACTS_DIR, pkg),
            signer: admin,
            namedAddresses: { ace: admin.accountAddress, ace_core: admin.accountAddress },
        });
        log(`published ${pkg}`);
    }
    // The commands take the deployment's core address; the admin account is both the core and the
    // only version.
    await publishCore(admin);
    await initializeCore(admin, admin.accountAddress, new Uint8Array());
    // Where each node serves is its own long-term resource, not part of a session.
    for (const n of nodes) {
        await submitOk(n.account, `${admin.accountAddress.toStringLong()}::worker_config::register_endpoints`, [n.userEndpoint, n.peerEndpoint]);
    }
    return { localnet, admin, core: admin.accountAddress, nodes, processes: [] };
}

/** BCS `vector<Option<pq_vss::HolderInfo>>`: each holder's key, `undefined` for a holder without
 *  one. */
export function holderInfos(holders: (ProtocolNode | undefined)[]): Uint8Array {
    const s = new Serializer();
    s.serializeU32AsUleb128(holders.length);
    for (const h of holders) {
        if (!h) {
            s.serializeU8(0);
            continue;
        }
        s.serializeU8(1);
        s.serializeFixedBytes(h.pk.toBytes());
    }
    return s.toUint8Array();
}

export function addrsOf(nodes: ProtocolNode[]): AccountAddress[] {
    return nodes.map((n) => n.account.accountAddress);
}

export function randomAddress(): AccountAddress {
    return AccountAddress.from(Uint8Array.from(randomBytes(32)));
}

/** The address a `SessionCreated` event of `module` names, from the transaction that created it. */
export function createdSession(out: TxnOutcome, module: 'pq_vss' | 'pq_dkg' | 'pq_dkr' | 'pq_recon'): AccountAddress {
    const e = out.events.find((ev) => ev.type.endsWith(`::${module}::SessionCreated`));
    assert(e !== undefined, `no ${module}::SessionCreated event in ${out.hash}`);
    return AccountAddress.fromString(String(e.data.session_addr), { maxMissingChars: 63 });
}

type Command = 'pq-vss-dealer' | 'pq-vss-recipient' | 'pq-dkg' | 'pq-dkr-src' | 'pq-dkr-dst' | 'pq-recon' | 'pq-epoch-change';

/** What each command takes besides the chain, the account and the state store: the flag that
 *  names its session, whether it serves peers (`--peer-port`), whether it decrypts (`--pke-dk`). */
const COMMANDS: Record<Command, { session: string; serves: boolean; decrypts: boolean }> = {
    'pq-vss-dealer': { session: '--vss-session', serves: true, decrypts: false },
    'pq-vss-recipient': { session: '--vss-session', serves: false, decrypts: true },
    'pq-dkg': { session: '--dkg-session', serves: true, decrypts: true },
    'pq-dkr-src': { session: '--dkr-session', serves: true, decrypts: true },
    'pq-dkr-dst': { session: '--dkr-session', serves: false, decrypts: true },
    'pq-recon': { session: '--recon-session', serves: true, decrypts: false },
    // Registers its own epoch key; serves only through the children that need it.
    'pq-epoch-change': { session: '--epoch-change-session', serves: true, decrypts: false },
};

/** What a command needs of a node: its account, peer port and state store, and the decryption key
 *  for a command that decrypts. */
export type SpawnNode = Pick<ProtocolNode, 'account' | 'port' | 'stateStore'> & { dkHex?: string };

/** Spawn `network-node <command>` for `node` on `session`, with `extra` flags. */
export function spawnProtocol(
    host: ProtocolHost, command: Command, node: SpawnNode, session: AccountAddress, extra: string[] = [],
): ChildProcess {
    const c = COMMANDS[command];
    assert(!c.decrypts || node.dkHex !== undefined, `${command} needs the node's decryption key`);
    const args = [
        command,
        '--ace-deployment-api', LOCALNET_URL,
        '--ace-deployment-addr', host.core.toStringLong(),
        '--account-addr', node.account.accountAddress.toStringLong(),
        '--account-sk', `0x${ed25519PrivateKeyHex(node.account)}`,
        '--state-store', node.stateStore,
        c.session, session.toStringLong(),
        ...(c.serves ? ['--peer-port', String(node.port)] : []),
        ...(c.decrypts ? ['--pke-dk', `0x${node.dkHex}`] : []),
        ...extra,
    ];
    const proc = spawnWithLog(args, `ace-${command}-${node.account.accountAddress.toStringLong().slice(0, 10)}`);
    host.processes.push(proc);
    return proc;
}

/** Resolves with the exit code once `proc` has exited (`null` if a signal ended it). */
export function exited(proc: ChildProcess): Promise<number | null> {
    if (proc.exitCode !== null || proc.signalCode !== null) return Promise.resolve(proc.exitCode);
    return new Promise((resolve) => proc.once('exit', (code) => resolve(code)));
}

/** Stop `procs` and wait until they have exited (their ports are free again). */
export async function stopAll(procs: ChildProcess[]): Promise<void> {
    const exits = procs.map(exited);
    procs.forEach((p) => p.kill('SIGTERM'));
    await Promise.all(exits);
}

/** Wait until the boolean view `fn(session)` is true. */
export async function waitForView(fn: MoveFunction, session: AccountAddress, what: string, timeoutMs: number): Promise<void> {
    await waitFor(what, async () => {
        try {
            return (await view(fn, [session.toStringLong()]))[0] === true;
        } catch {
            return false;
        }
    }, timeoutMs, 2_000);
}

/** Wait until `done()`, or fail after `timeoutMs`. */
export async function waitUntil(what: string, done: () => boolean, timeoutMs: number): Promise<void> {
    await waitFor(what, async () => done(), timeoutMs, 1_000);
}
