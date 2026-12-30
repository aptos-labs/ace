// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * `ace deployment new` — the deployment wizard.
 *
 *   1. Release preflight (clean tree at a release tag; see `release-preflight.ts`).
 *   2. Network, operator key, funding.
 *   3. Publish the core package at the operator's account C (the deployment's address).
 *   4. Deploy the first contract X: a resource account of the operator (seed = release tag) with
 *      the contract packages.
 *   5. Optional Geomi keys; print the operator onboarding blob.
 *   6. Collect the first committee (address + endpoint of each node) and the epoch duration;
 *      `C::core::initialize(X, genesis handoff)` then `X::network::activate()`.
 *   7. Save the deployment profile (`aceAddr` = C) to `~/.ace/config.json`.
 */

import { AccountAddress, Aptos, AptosConfig, type Account } from '@aptos-labs/ts-sdk';
import { confirm } from '@inquirer/prompts';

import { CLI } from '../../cli-name.js';
import { loadConfig, makeDeploymentKey, saveConfig, type TrackedDeployment } from '../../config.js';
import {
    CORE_PACKAGE,
    aptosCliVersion,
    coreNamedAddresses,
    ed25519PrivateKeyHex,
    prepareScratch,
    publishPackage,
    removeScratch,
} from '../../deploy-contracts.js';
import { deployContract } from '../../contract/deploy.js';
import { runGenesis } from '../../genesis.js';
import { inferNetwork } from '../../network-client.js';
import { buildNote, printRelease, releasePreflight, type ReleaseInfo } from '../../release-preflight.js';
import { fundOperator } from './funding.js';
import {
    printOperatorBlob,
    promptCommittee,
    promptEpochDuration,
    promptGeomiKeys,
    promptNetwork,
    promptOperatorKey,
    type NetworkName,
} from './prompts.js';

/** APT the operator moves to the first contract's account to pay for its publishes. */
const CONTRACT_FUND_OCTAS = 200_000_000n;

function makeAptos(rpcUrl: string, faucet?: string, apiKey?: string): Aptos {
    return new Aptos(new AptosConfig({
        network: inferNetwork(rpcUrl),
        fullnode: rpcUrl,
        faucet,
        clientConfig: apiKey ? { HEADERS: { Authorization: `Bearer ${apiKey}` } } : undefined,
    }));
}

async function coreInitialized(aptos: Aptos, core: string): Promise<boolean | undefined> {
    try {
        const [initialized] = await aptos.view({ payload: { function: `${core}::core::initialized`, functionArguments: [] } });
        return initialized === true;
    } catch {
        return undefined;
    }
}

/** Publish the core at the operator's account, unless a previous run did. */
async function publishCore(aptos: Aptos, operator: Account, rpcUrl: string, release: ReleaseInfo, note: string): Promise<void> {
    const core = operator.accountAddress.toStringLong();
    const initialized = await coreInitialized(aptos, core);
    if (initialized) throw new Error(`The core at ${core} is already initialized: this operator already runs a deployment.`);
    if (initialized === false) {
        console.log(`Core already published at ${core}; skipping.`);
        return;
    }
    console.log(`Publishing the core at ${core} ...`);
    const scratch = prepareScratch({ versionStr: release.version, buildNote: note });
    try {
        await publishPackage({
            packageDir: `${scratch.contractsDir}/${CORE_PACKAGE}`, privateKeyHex: ed25519PrivateKeyHex(operator),
            rpcUrl, namedAddresses: coreNamedAddresses(core),
        });
    } finally {
        removeScratch(scratch);
    }
}

async function saveProfile(dep: TrackedDeployment): Promise<string> {
    const config = loadConfig();
    const key = makeDeploymentKey(dep.rpcUrl, dep.aceAddr);
    config.deployments[key] = dep;
    if (!config.defaultDeployment) {
        config.defaultDeployment = key;
    } else if (config.defaultDeployment !== key) {
        const current = config.deployments[config.defaultDeployment];
        const setDefault = await confirm({
            message: `Set "${dep.alias}" as the default deployment? (current default: ${current?.alias ?? config.defaultDeployment})`,
            default: false,
        });
        if (setDefault) config.defaultDeployment = key;
    }
    saveConfig(config);
    return key;
}

function printDone(dep: TrackedDeployment, contract: string, key: string, release: ReleaseInfo): void {
    console.log('══════════════════════════════════════════════════════════════════════');
    console.log('  Deployment complete.');
    console.log();
    console.log(`  Profile alias        : ${dep.alias}`);
    console.log(`  Core address         : ${dep.aceAddr}   (the deployment's address; share this)`);
    console.log(`  Running ACE contract : ${contract}   (the protocol packages the core points at)`);
    console.log(`  Release              : ${release.tag} / v${release.version}`);
    console.log(`  Network              : ${dep.network}`);
    console.log(`  Saved profile        : ~/.ace/config.json (entry "${key}")`);
    console.log();
    console.log('  The operator private key is stored in the profile; keep ~/.ace/config.json safe.');
    console.log();
    console.log('  Next steps:');
    console.log(`    ${CLI} network-status -w             # live monitor the running network`);
    console.log(`    ${CLI} deployment ls                 # list saved deployment profiles`);
    console.log(`    ${CLI} contract deploy --seed <s>    # deploy a new ACE contract for the committee to switch to`);
    console.log('══════════════════════════════════════════════════════════════════════');
}

export async function deploymentNewCommand(): Promise<void> {
    const release = releasePreflight('deployment new');
    printRelease(release);
    const { network, rpcUrl, faucet } = await promptNetwork();
    const operator = await promptOperatorKey();
    const core = operator.accountAddress.toStringLong();
    console.log(`\nOperator account: ${core}\n(The core package is published at this address; it is the deployment's address.)\n`);
    const aptos = makeAptos(rpcUrl, faucet);
    await fundOperator({ aptos, addr: core, network, faucet, neededApt: 5 });

    const note = buildNote(release, await aptosCliVersion());
    await publishCore(aptos, operator, rpcUrl, release, note);
    console.log(`Deploying the first ACE contract (seed "${release.tag}") ...`);
    const contract = await deployContract({
        aptos, rpcUrl, deployer: operator, core, seed: release.tag, fundOctas: CONTRACT_FUND_OCTAS,
        releaseVersion: release.version, buildNote: note,
    });
    console.log(`  ✓ First ACE contract at ${contract}\n`);

    const geomi = await promptGeomiKeys(network);
    printOperatorBlob(JSON.stringify({ rpcUrl, aceAddr: core, rpcApiKey: geomi.sharedNodeApiKey, gasStationKey: geomi.gasStationApiKey }));
    const members = await promptCommittee();
    const epochDurationSecs = await promptEpochDuration();
    console.log(`\nGenesis: core::initialize(${contract}, ${members.length} nodes, ${epochDurationSecs}s epochs), then network::activate() ...`);
    const txns = await runGenesis({ aptos: makeAptos(rpcUrl, faucet, geomi.sharedNodeApiKey), operator, contract, members, epochDurationSecs });
    console.log(`  ✓ Epoch 0 live. Txns: ${txns.initializeTxn}, ${txns.activateTxn}\n`);

    const dep: TrackedDeployment = {
        rpcUrl, aceAddr: core, adminAddress: core, adminPrivateKey: `0x${ed25519PrivateKeyHex(operator)}`,
        ...geomi, alias: `${network}-${release.tag}`, network: network satisfies NetworkName,
        deployedAtTag: release.tag, deployedAtCommit: release.commit, deployedAt: new Date().toISOString(),
    };
    printDone(dep, AccountAddress.fromString(contract).toStringLong(), await saveProfile(dep), release);
}
