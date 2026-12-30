// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * The operator CLI (`cli/`) run the way operators run it: `ace <command>` (`tsx
 * cli/src/index.ts`) with a `~/.ace/config.json` of its own, in a temporary HOME that holds the
 * deployment's profile and one profile per node. The Move package cache stays the user's
 * (`MOVE_HOME`), and the release preflight is relaxed (`ACE_DEPLOYMENT_NEW_SKIP_TAG_CHECK=1`):
 * scenarios run at untagged commits.
 */

import { Account, AccountAddress } from '@aptos-labs/ts-sdk';
import * as ACE from '@aptos-labs/ace-sdk';
import { spawn } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { makeDeploymentKey, makeNodeKey, type Config, type TrackedNode } from '../../cli/src/config.js';
import { SKIP_TAG_CHECK_ENV, type ReleaseInfo } from '../../cli/src/release-preflight.js';
import { ed25519PrivateKeyHex } from './chain';
import { LOCALNET_URL, REPO_ROOT } from './config';
import { readNetwork } from './ace/read';

/** The deployment profile's alias; node i's is `node-i`. */
export const DEPLOYMENT_ALIAS = 'lifecycle';
export const nodeAlias = (i: number): string => `node-${i}`;

export interface OperatorCli {
    /** The HOME the CLI runs with. */
    home: string;
    core: AccountAddress;
    /** nodes[i]: worker i's profile (`node-i`). */
    nodes: TrackedNode[];
}

/** Write the profiles `ace deployment new` (the operator's) and `ace node new` (each worker's)
 *  would have saved. */
export function writeProfiles(opts: { core: AccountAddress; operator: Account; workers: Account[]; release: ReleaseInfo }): OperatorCli {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'ace-operator-home-'));
    const aceAddr = opts.core.toStringLong();
    const nodes: TrackedNode[] = opts.workers.map((w, i) => ({
        rpcUrl: LOCALNET_URL, aceAddr, accountAddr: w.accountAddress.toStringLong(),
        accountSk: `0x${ed25519PrivateKeyHex(w)}`, alias: nodeAlias(i),
    }));
    const deploymentKey = makeDeploymentKey(LOCALNET_URL, aceAddr);
    const config: Config = {
        defaultDeployment: deploymentKey,
        deployments: {
            [deploymentKey]: {
                rpcUrl: LOCALNET_URL, aceAddr, adminAddress: aceAddr, adminPrivateKey: `0x${ed25519PrivateKeyHex(opts.operator)}`,
                alias: DEPLOYMENT_ALIAS, network: 'localnet', deployedAtTag: opts.release.tag, deployedAtCommit: opts.release.commit,
            },
        },
        nodes: Object.fromEntries(nodes.map((n) => [makeNodeKey(LOCALNET_URL, aceAddr, n.accountAddr), n])),
    };
    fs.mkdirSync(path.join(home, '.ace'));
    fs.writeFileSync(path.join(home, '.ace', 'config.json'), JSON.stringify(config, null, 2), { mode: 0o600 });
    return { home, core: opts.core, nodes };
}

/** Run `ace <args>`; its output is shown indented and returned. Throws unless it exits 0. */
export function ace(cli: OperatorCli, args: string[]): Promise<string> {
    console.log(`  $ ace ${args.join(' ')}`);
    const tsx = path.join(REPO_ROOT, 'scenarios', 'node_modules', '.bin', 'tsx');
    const env = {
        ...process.env, HOME: cli.home, MOVE_HOME: process.env.MOVE_HOME ?? path.join(os.homedir(), '.move'), [SKIP_TAG_CHECK_ENV]: '1',
    };
    const child = spawn(tsx, [path.join(REPO_ROOT, 'cli', 'src', 'index.ts'), ...args], {
        cwd: path.join(REPO_ROOT, 'cli'), env, stdio: ['ignore', 'pipe', 'pipe'],
    });
    const who = args.includes('-p') ? args[args.indexOf('-p') + 1] : 'ace';
    let out = '';
    const show = (b: Buffer) => {
        out += b.toString();
        process.stdout.write(b.toString().replace(/^(?=.)/gm, `    ${who} | `));
    };
    child.stdout.on('data', show);
    child.stderr.on('data', show);
    return new Promise((resolve, reject) => {
        child.once('error', reject);
        child.once('close', (code) => (code === 0 ? resolve(out) : reject(new Error(`ace ${args.slice(0, 2).join(' ')} exited with code ${code}`))));
    });
}

export interface ProposalFile {
    description: string;
    contract: AccountAddress;
    nodes: AccountAddress[];
    epochDurationSecs: bigint;
    secretsToRetain: AccountAddress[];
    /** Primitive ids, one DKG each. */
    newSecrets: number[];
}

/** The PQ PRF primitive of `new_secrets`. */
export const PQ_PRF_PRIMITIVE = ACE.network.PRIMITIVE_PILVI_DPRF_13824_Q318;

const tomlAddrs = (addrs: AccountAddress[]): string => `[${addrs.map((a) => `"${a.toStringLong()}"`).join(', ')}]`;

/** `ace proposal new <file> -p node-i`; returns the proposal's voting session. */
export async function proposalNew(cli: OperatorCli, i: number, p: ProposalFile): Promise<AccountAddress> {
    const file = path.join(cli.home, `proposal-${Date.now()}.toml`);
    fs.writeFileSync(file, [
        `description = ${JSON.stringify(p.description)}`,
        `contract = "${p.contract.toStringLong()}"`,
        `nodes = ${tomlAddrs(p.nodes)}`,
        `epoch_duration_secs = ${p.epochDurationSecs}`,
        `secrets_to_retain = ${tomlAddrs(p.secretsToRetain)}`,
        `new_secrets = [${p.newSecrets.join(', ')}]`,
    ].join('\n') + '\n');
    await ace(cli, ['proposal', 'new', file, '-p', nodeAlias(i)]);
    const state = await readNetwork(cli.core);
    const slot = state.nodes.findIndex((n) => n.addr.toStringLong() === cli.nodes[i]!.accountAddr);
    const proposal = state.proposals[slot];
    if (!proposal) throw new Error(`no proposal of ${nodeAlias(i)} in epoch ${state.epoch}`);
    return proposal.votingSession;
}

/** `ace contract vet <contract> -p node-i`, for each of `vetters`, all at once; throws unless every
 *  one passes (the command exits 1 when vetting fails). */
export async function contractVets(cli: OperatorCli, contract: AccountAddress, vetters: number[]): Promise<void> {
    await Promise.all(vetters.map((i) => ace(cli, ['contract', 'vet', contract.toStringLong(), '-p', nodeAlias(i)])));
}

/** `ace proposal vote <session> --yes -p node-i`, for each of `voters`, all at once. */
export async function proposalVotes(cli: OperatorCli, session: AccountAddress, voters: number[]): Promise<void> {
    await Promise.all(voters.map((i) => ace(cli, ['proposal', 'vote', session.toStringLong(), '--yes', '-p', nodeAlias(i)])));
}
