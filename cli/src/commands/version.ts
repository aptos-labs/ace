// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * `ace version deploy` and `ace version vet`.
 *
 * A version is the ACE packages published at a resource account X of a deployer D for a seed:
 * X = sha3_256(D ‖ seed ‖ 0xFF). Anyone may deploy one; it takes over only when the committee
 * passes a proposal naming it. `vet` is the check `proposal review` / `proposal vote` run before
 * backing such a switch.
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';
import { confirm } from '@inquirer/prompts';

import { CLI } from '../cli-name.js';
import { aptosCliVersion } from '../deploy-contracts.js';
import { accountFromKey, buildAptos } from '../network-client.js';
import { buildNote, printRelease, releasePreflight } from '../release-preflight.js';
import { resolveChainEndpoint } from '../resolve-profile.js';
import { deployVersion, versionAddress } from '../version/deploy.js';
import { formatVetting, vetVersion } from '../version/vetting.js';

const OCTAS_PER_APT = 100_000_000;

function parseApt(raw: string): bigint {
    const apt = Number(raw);
    if (!Number.isFinite(apt) || apt <= 0) throw new Error(`--fund must be a positive APT amount; got "${raw}"`);
    return BigInt(Math.round(apt * OCTAS_PER_APT));
}

export async function versionDeployCommand(opts: {
    seed: string;
    core?: string;
    fund: string;
    yes?: boolean;
    profile?: string;
    account?: string;
}): Promise<void> {
    const release = releasePreflight('version deploy');
    printRelease(release);
    const ep = resolveChainEndpoint(opts.profile, opts.account);
    if (!ep.privateKey) throw new Error(`${ep.source} has no signing key; pick a profile that has one (-p <alias>).`);
    const deployer = accountFromKey(ep.privateKey);
    const core = AccountAddress.fromString(opts.core ?? ep.aceAddr).toStringLong();
    const fundOctas = parseApt(opts.fund);
    const version = versionAddress(deployer.accountAddress, opts.seed);
    console.log(`Deployer : ${deployer.accountAddress.toStringLong()} (${ep.source})`);
    console.log(`Core     : ${core}`);
    console.log(`Seed     : "${opts.seed}"`);
    console.log(`Version  : ${version}`);
    console.log(`Funding  : ${opts.fund} APT moved to the version address for its publish gas; whatever is left`);
    console.log('           stays there for good (no key controls a version once it is deployed).');
    console.log();
    if (!opts.yes && !(await confirm({ message: 'Deploy this version?', default: true }))) return;

    const aptos = buildAptos(ep.rpcUrl, ep.rpcApiKey);
    const note = buildNote(release, await aptosCliVersion());
    await deployVersion({
        aptos, rpcUrl: ep.rpcUrl, deployer, core, seed: opts.seed, fundOctas,
        releaseVersion: release.version, buildNote: note,
    });
    console.log();
    console.log(`✓ Version deployed at ${version}`);
    console.log();
    console.log('It runs the network only after the committee passes a proposal naming it:');
    console.log(`  ${CLI} proposal new --next-version ${version}`);
    console.log(`  ${CLI} version vet ${version}     # what reviewers check before voting`);
}

export async function versionVetCommand(address: string, opts: { core?: string; profile?: string; account?: string }): Promise<void> {
    const ep = resolveChainEndpoint(opts.profile, opts.account);
    const core = AccountAddress.fromString(opts.core ?? ep.aceAddr).toStringLong();
    const version = AccountAddress.fromString(address).toStringLong();
    const result = await vetVersion({
        aptos: buildAptos(ep.rpcUrl, ep.rpcApiKey), core, version, log: line => console.log(line),
    });
    console.log();
    for (const line of formatVetting(result)) console.log(line);
    if (!result.passed) process.exitCode = 1;
}
