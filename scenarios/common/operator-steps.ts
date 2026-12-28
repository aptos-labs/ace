// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * The CLI's interactive commands, run one level below their prompts with the functions the
 * commands themselves call: `ace deployment new` (a wizard) and `ace proposal review` (a live
 * screen with a [V]ote key).
 */

import { Account, AccountAddress, Aptos, AptosConfig } from '@aptos-labs/ts-sdk';

import { NetworkClient, inferNetwork } from '../../cli/src/network-client.js';
import {
    CORE_PACKAGE, aptosCliVersion, coreNamedAddresses, ed25519PrivateKeyHex, prepareScratch, publishPackage, removeScratch,
} from '../../cli/src/deploy-contracts.js';
import { runGenesis, type CommitteeMember } from '../../cli/src/genesis.js';
import { buildNote, printRelease, releasePreflight, SKIP_TAG_CHECK_ENV, type ReleaseInfo } from '../../cli/src/release-preflight.js';
import { plainLabeler } from '../../cli/src/render/format.js';
import { renderProposal } from '../../cli/src/render/proposal.js';
import type { TrackedNode } from '../../cli/src/config.js';
import { deployVersion } from '../../cli/src/version/deploy.js';
import { versionSwitchGate } from '../../cli/src/version/gate.js';
import { LOCALNET_URL } from './config';
import { assert, log } from './helpers';

/** What `deployment new` moves to the first version's account (its `VERSION_FUND_OCTAS`). */
const FIRST_VERSION_FUND_OCTAS = 200_000_000n;

/**
 * `ace deployment new` after its prompts (network: localnet; operator key: `operator`, funded;
 * committee: `members`; epoch duration): release preflight, publish the core at the operator's
 * account, deploy the first version (seed: the release tag), genesis.
 */
export async function deploymentNew(operator: Account, members: CommitteeMember[], epochDurationSecs: number): Promise<{
    core: AccountAddress;
    version: AccountAddress;
    release: ReleaseInfo;
}> {
    process.env[SKIP_TAG_CHECK_ENV] = '1';
    const release = releasePreflight('deployment new');
    printRelease(release);
    const aptos = new Aptos(new AptosConfig({ network: inferNetwork(LOCALNET_URL), fullnode: LOCALNET_URL }));
    const core = operator.accountAddress.toStringLong();
    const note = buildNote(release, await aptosCliVersion());
    const scratch = prepareScratch({ versionStr: release.version, buildNote: note });
    try {
        await publishPackage({
            packageDir: `${scratch.contractsDir}/${CORE_PACKAGE}`, privateKeyHex: ed25519PrivateKeyHex(operator),
            rpcUrl: LOCALNET_URL, namedAddresses: coreNamedAddresses(core),
        });
    } finally {
        removeScratch(scratch);
    }
    const version = await deployVersion({
        aptos, rpcUrl: LOCALNET_URL, deployer: operator, core, seed: release.tag, fundOctas: FIRST_VERSION_FUND_OCTAS,
        releaseVersion: release.version, buildNote: note,
    });
    await runGenesis({ aptos, operator, version, members, epochDurationSecs });
    log(`deployment new: core ${core}, first version ${version} (seed "${release.tag}"), ${members.length} nodes`);
    return { core: AccountAddress.fromString(core), version: AccountAddress.fromString(version), release };
}

/**
 * `ace proposal review -s <session> -p <node>` with [V] pressed: show the proposal, vet the
 * version it names (the screen's gate) and vote once the gate allows it.
 */
export async function reviewAndVote(node: TrackedNode, session: AccountAddress): Promise<void> {
    const client = NetworkClient.fromNode(node);
    const view = await client.getStateView();
    const hit = view.activeProposals().find((a) => a.proposal.votingSession.equals(session));
    assert(hit !== undefined, `no active proposal with session ${session.toStringLong()}`);
    for (const line of renderProposal(hit.slot, hit.proposal, view, plainLabeler)) console.log(`    review ${node.alias} | ${line}`);
    const gate = await versionSwitchGate({ client, view, target: hit.proposal.epochSpec.version });
    for (const line of gate.lines) console.log(`    review ${node.alias} | ${line}`);
    assert(gate.allowed, `${node.alias}: the review refuses to vote`);
    const hash = await client.submitVote(view.version.toStringLong(), session);
    log(`${node.alias} reviewed and voted (txn ${hash})`);
}
