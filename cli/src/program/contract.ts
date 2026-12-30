// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import type { Command } from 'commander';

import { contractDeployCommand, contractVetCommand } from '../commands/contract.js';
import { action } from './run.js';

/** Help text for commands whose output shows both a Core and an ACE contract line. */
export const CORE_AND_CONTRACT_HELP = `
Core is the deployment's fixed address. ACE contract is the set of ACE protocol packages the core
currently points at (the one that runs the network); the committee can switch it by proposal.`;

const DEPLOY_HELP = `
An ACE contract is the set of ACE protocol packages (pke, secret-usage, pq-vss, pq-recon, pq-dkg,
pq-dkr, voting, network) at one address. The core, the deployment's fixed address, points at the
ACE contract that runs the network.

The ACE contract address is X = sha3_256(deployer ‖ seed ‖ 0xFF): the deployer (the profile's
account: a node's account, or a deployment's operator) creates resource account X, funds it with
--fund APT for its publish gas, and publishes the ACE contract packages there with the aptos CLI.
The network package comes last and takes X's signer capability, which zeroes X's key: nobody can
change or use X afterwards (leftover APT stays there). Re-running with the same seed resumes a
deployment that stopped half-way.

An ACE contract runs the network only after the committee passes a proposal naming it
(ace proposal new --next-contract X); reviewers vet it first (ace contract vet X).

Needs the aptos CLI on PATH and a clean tree at a release tag (ACE_DEPLOYMENT_NEW_SKIP_TAG_CHECK=1
relaxes this for local experiments).`;

const VET_HELP = `
Checks, against the deployment's core:
  - X's authentication key is all zeros (nobody holds a key to X);
  - 0x1::code::PackageRegistry at X holds exactly the ACE contract packages, each immutable;
  - the modules at X equal, byte for byte, the modules rebuilt from the local sources
    (<repo>/contracts) with \`aptos move build-publish-payload\` and the named addresses
    ace=X, ace_core=<core>, deployer=<X::network::deployer()>; none missing, none extra.
The rebuild only matches with the sources X was built from (check out its release tag) and the
same aptos CLI / Move compiler version; the output shows both. Exits 1 when vetting fails.`;

export function registerContract(program: Command): void {
    const cmd = program.command('contract')
        .description('Deploy and vet ACE contracts (the protocol packages the core points at)');
    cmd.command('deploy')
        .description('Deploy a new ACE contract for the deployment\'s committee to switch to; prints its address')
        .requiredOption('--seed <seed>', 'Resource-account seed; one ACE contract per deployer and seed')
        .option('--core <addr>', 'Core address of the deployment (default: the profile\'s)')
        .option('--fund <apt>', 'APT moved to the ACE contract account for its publish gas', '2')
        .option('-y, --yes', 'Skip the confirmation prompt')
        .option('-p, --profile <alias>', 'Node or deployment profile whose account deploys')
        .option('-a, --account <addr>', 'Account address of the profile to use')
        .addHelpText('after', DEPLOY_HELP)
        .action(action((opts: { seed: string; core?: string; fund: string; yes?: boolean; profile?: string; account?: string }) =>
            contractDeployCommand(opts)));
    cmd.command('vet <address>')
        .description('Check that an address holds exactly the ACE contract packages built from the local sources')
        .option('--core <addr>', 'Core address of the deployment (default: the profile\'s)')
        .option('-p, --profile <alias>', 'Node or deployment profile to read through')
        .option('-a, --account <addr>', 'Account address of the profile to use')
        .addHelpText('after', VET_HELP)
        .action(action((address: string, opts: { core?: string; profile?: string; account?: string }) => contractVetCommand(address, opts)));
}
