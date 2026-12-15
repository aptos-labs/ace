// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { createHash } from 'node:crypto';
import { type Result } from '@aptos-labs/ace-sdk';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Account, AccountAddress } from '@aptos-labs/ts-sdk';

import { ACE_CONTRACTS, setupAceNetworkAndWorkers, type AceNetworkState } from './common/ace-network';
import { REPO_ROOT } from './common/config';
import {
    assert, assertTxnSuccess, cleanupScenario, createAptos, deployContracts, ed25519PrivateKeyHex,
    fundAccount, log, prepareContractsPublishScratch, publishMovePackage, rmContractsPublishScratch,
    setupBaseAceActors, sleep, startLocalnet, submitTxn, waitFor, type CommittedTxn,
} from './common/helpers';
import { deployOriginContract, makeStateStoreDir, pqDerive, runPqDkg, waitForPqKeys } from './common/pq';

type Release = { addr: AccountAddress; manifestDigest: Uint8Array };

async function publishRelease(core: AccountAddress, broken = false): Promise<Release> {
    const releaseAccount = Account.generate();
    await fundAccount(releaseAccount.accountAddress);
    const scratch = prepareContractsPublishScratch(join(REPO_ROOT, 'contracts'), core.toStringLong());
    const packageDir = join(scratch.contractsDir, 'client-view');
    try {
        const manifest = join(packageDir, 'Move.toml');
        writeFileSync(manifest, readFileSync(manifest, 'utf8').replace(
            'ace_version = "_"', `ace_version = "${releaseAccount.accountAddress.toStringLong()}"`,
        ));
        if (broken) {
            const source = join(packageDir, 'sources', 'client_view.move');
            const code = readFileSync(source, 'utf8');
            writeFileSync(source, code.replace(
                'assert!(active == @ace_version, E_RELEASE_NOT_ACTIVE);',
                'assert!(active != @ace_version, E_RELEASE_NOT_ACTIVE);',
            ));
        }
        await publishMovePackage(packageDir, ed25519PrivateKeyHex(releaseAccount));
        const module = await createAptos().getAccountModule({
            accountAddress: releaseAccount.accountAddress,
            moduleName: 'client_view',
        });
        return {
            addr: releaseAccount.accountAddress,
            manifestDigest: createHash('sha3-256').update(Buffer.from(module.bytecode.slice(2), 'hex')).digest(),
        };
    } finally {
        rmContractsPublishScratch(scratch);
    }
}

function assertReleaseAbort(result: Result<CommittedTxn>, code: string): void {
    const message = result.isOk ? result.okValue!.asAbortOrThrow().vmStatus : String(result.errValue);
    assert(message.includes(code), `expected ${code}, got ${message}`);
}

async function main(): Promise<void> {
    const localnet = await startLocalnet();
    let ace: AceNetworkState | undefined;
    try {
        const { admin, adminAddr, alice } = await setupBaseAceActors();
        await deployContracts(admin, [...ACE_CONTRACTS], { immutable: true });
        const initial = await publishRelease(admin.accountAddress);
        const target = await publishRelease(admin.accountAddress);
        const broken = await publishRelease(admin.accountAddress, true);
        ace = await setupAceNetworkAndWorkers({
            adminAccount: admin, totalWorkers: 4, epoch0WorkerIndices: [0, 1, 2, 3],
            epoch0Threshold: 3, fundAccount, initialRelease: initial,
            stateStoreDir: makeStateStoreDir(),
        });
        const voters = ace.epoch0WorkerAccounts;
        const [proposer, voter2, voter3] = voters as [Account, Account, Account, Account];
        const proposerAddr = proposer.accountAddress.toStringLong();
        const aptos = createAptos();
        const call = (signer: Account, name: string, args: unknown[]) =>
            submitTxn({ signer, entryFunction: `${adminAddr}::core::${name}`, args });
        const view = (name: string, args: string[] = []) => aptos.view({
            payload: { function: `${adminAddr}::core::${name}`, functionArguments: args },
        });
        const expiration = async (seconds: number) =>
            (BigInt((await aptos.getLedgerInfo()).ledger_timestamp) + BigInt(seconds) * 1_000_000n).toString();
        const propose = async (release: Release, expiresAt?: string) => {
            assertTxnSuccess(await call(proposer, 'propose_release', [
                release.addr.toStringLong(), Array.from(release.manifestDigest), expiresAt ?? await expiration(90),
            ]), 'propose release');
            return String((await view('proposal_id', [proposerAddr]))[0]);
        };
        const approve = async (id: string) => {
            assertTxnSuccess(await call(voter2, 'approve_release', [proposerAddr, id]), 'second vote');
            assertTxnSuccess(await call(voter3, 'approve_release', [proposerAddr, id]), 'third vote');
        };
        const activate = (id: string) => call(alice, 'activate_release', [proposerAddr, id]);
        const active = async () => {
            const [epoch, address] = await view('active_version');
            return [String(epoch), AccountAddress.fromString(String(address)).toStringLong()];
        };

        await waitForPqKeys(ace.adminAccountAddress, ace.workerAccounts);
        const contractId = await deployOriginContract(admin);
        const keypairId = await runPqDkg({
            approvers: voters.slice(0, 3), adminAddr, adminAccountAddress: ace.adminAccountAddress,
            expectedSecretsCountAfter: 1,
        });
        await sleep(10_000);
        const label = new TextEncoder().encode('release-upgrade');
        const deployment = ace.aceDeployment;
        const derive = (nonce: string) => pqDerive({
            aceDeployment: deployment, keypairId, contractId, label, owner: alice, nonce,
        });

        const [beforeEpoch, beforeAddress] = await active();
        assert(beforeAddress === initial.addr.toStringLong(), 'expected initial release');
        const before = Buffer.from(await derive('release-initial'));

        const expiresAt = await expiration(10);
        const expired = await propose(target, expiresAt);
        await waitFor('proposal expiry', async () =>
            BigInt((await aptos.getLedgerInfo()).ledger_timestamp) >= BigInt(expiresAt), 30_000, 250);
        assertReleaseAbort(await activate(expired), 'E_STALE_PROPOSAL');
        assertTxnSuccess(await call(alice, 'clear_stale_release', [proposerAddr, expired]), 'clear expired proposal');
        assert(before.equals(await derive('release-after-expiry')), 'expiry must preserve serving');

        const id = await propose(target);
        assertReleaseAbort(await activate(id), 'E_NO_QUORUM');
        await approve(id);
        assertTxnSuccess(await activate(id), 'activate target');
        const [afterEpoch, afterAddress] = await active();
        assert(afterEpoch === beforeEpoch && afterAddress === target.addr.toStringLong(),
            'code-only activation must preserve the epoch and select the target');
        assert(before.equals(await derive('release-target')), 'activation must preserve the PQ output');
        assertReleaseAbort(await activate(id), 'E_STALE_PROPOSAL');

        const brokenId = await propose(broken);
        await approve(brokenId);
        assertTxnSuccess(await activate(brokenId), 'activate broken client view');
        let brokenViewAborted = false;
        try {
            await derive('release-broken');
        } catch (error) {
            brokenViewAborted = /abort|E_RELEASE_NOT_ACTIVE/i.test(String(error));
        }
        assert(brokenViewAborted, 'broken release view must abort');

        const rollbackId = await propose(target);
        await approve(rollbackId);
        assertTxnSuccess(await activate(rollbackId), 'replace the broken release through Core');
        assert(before.equals(await derive('release-recovered')), 'recovery must preserve the PQ output');
        log('Code-only activation, expiry, and recovery preserved the PQ output using Core-routed SDK reads.');
    } finally {
        cleanupScenario(ace?.workers ?? [], localnet);
    }
}

main().catch((error) => {
    console.error('Test failed:', error);
    process.exitCode = 1;
});
