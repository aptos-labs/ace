// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import type { Command } from 'commander';

import { versionDeployCommand, versionVetCommand } from '../commands/version.js';
import { action } from './run.js';

const DEPLOY_HELP = `
The version address is X = sha3_256(deployer ‖ seed ‖ 0xFF): the deployer (the profile's account:
a node's account, or a deployment's operator) creates resource account X, funds it with --fund APT
for its publish gas, and publishes the version packages there with the aptos CLI. The network
package comes last and takes X's signer capability, which zeroes X's key: nobody can change or
use X afterwards (leftover APT stays there). Re-running with the same seed resumes a deployment
that stopped half-way.

A version runs the network only after the committee passes a proposal naming it
(ace proposal new --next-version X); reviewers vet it first (ace version vet X).

Needs the aptos CLI on PATH and a clean tree at a release tag (ACE_DEPLOYMENT_NEW_SKIP_TAG_CHECK=1
relaxes this for local experiments).`;

const VET_HELP = `
Checks, against the deployment's core:
  - X's authentication key is all zeros (nobody holds a key to X);
  - 0x1::code::PackageRegistry at X holds exactly the version packages, each immutable;
  - the modules at X equal, byte for byte, the modules rebuilt from the local sources
    (<repo>/contracts) with \`aptos move build-publish-payload\` and the named addresses
    ace=X, ace_core=<core>, deployer=<X::network::deployer()>; none missing, none extra.
The rebuild only matches with the sources X was built from (check out its release tag) and the
same aptos CLI / Move compiler version; the output shows both. Exits 1 when vetting fails.`;

export function registerVersion(program: Command): void {
    const cmd = program.command('version').description('Deploy and vet ACE versions (the packages the core points at)');
    cmd.command('deploy')
        .description('Deploy a new version for the deployment\'s committee to switch to; prints its address')
        .requiredOption('--seed <seed>', 'Resource-account seed; one version per deployer and seed')
        .option('--core <addr>', 'Core address of the deployment (default: the profile\'s)')
        .option('--fund <apt>', 'APT moved to the version account for its publish gas', '2')
        .option('-y, --yes', 'Skip the confirmation prompt')
        .option('-p, --profile <alias>', 'Node or deployment profile whose account deploys')
        .option('-a, --account <addr>', 'Account address of the profile to use')
        .addHelpText('after', DEPLOY_HELP)
        .action(action((opts: { seed: string; core?: string; fund: string; yes?: boolean; profile?: string; account?: string }) =>
            versionDeployCommand(opts)));
    cmd.command('vet <address>')
        .description('Check that a version address holds exactly the ACE packages built from the local sources')
        .option('--core <addr>', 'Core address of the deployment (default: the profile\'s)')
        .option('-p, --profile <alias>', 'Node or deployment profile to read through')
        .option('-a, --account <addr>', 'Account address of the profile to use')
        .addHelpText('after', VET_HELP)
        .action(action((address: string, opts: { core?: string; profile?: string; account?: string }) => versionVetCommand(address, opts)));
}
