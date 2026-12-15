// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { createHash } from 'node:crypto';
import { AceDeployment, type Result } from '@aptos-labs/ace-sdk';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Account, AccountAddress } from '@aptos-labs/ts-sdk';

import { ACE_CONTRACTS, setupAceNetworkAndWorkers, type AceNetworkState } from './common/ace-network';
import { REPO_ROOT } from './common/config';
import {
    assert, assertTxnSuccess, cleanupScenario, createAptos, deployContracts, ed25519PrivateKeyHex,
    fundAccount, getNetworkState, log, prepareContractsPublishScratch, publishMovePackage, rmContractsPublishScratch,
    setupBaseAceActors, sleep, startLocalnet, submitTxn, waitFor, type CommittedTxn,
} from './common/helpers';
import { deployOriginContract, makeStateStoreDir, pqDerive, runPqDkg, waitForPqKeys } from './common/pq';

type Release = { addr: AccountAddress; manifestDigest: Uint8Array };

async function publishRelease(aceAddress: AccountAddress, broken = false): Promise<Release> {
    const releaseAccount = Account.generate();
    await fundAccount(releaseAccount.accountAddress);
    const scratch = prepareContractsPublishScratch(join(REPO_ROOT, 'contracts'), aceAddress.toStringLong());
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
                'let (current, previous, pending) = network::pq_key_labels();',
                'assert!(false, 1);\n        let (current, previous, pending) = network::pq_key_labels();',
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

async function publishCore(): Promise<Account> {
    const account = Account.generate();
    await fundAccount(account.accountAddress);
    const packageDir = mkdtempSync(join(tmpdir(), 'ace-core-'));
    try {
        cpSync(join(REPO_ROOT, 'contracts', 'core'), packageDir, {
            recursive: true,
            filter: (source) => !source.endsWith('/build'),
        });
        const manifest = join(packageDir, 'Move.toml');
        writeFileSync(manifest, readFileSync(manifest, 'utf8').replace(
            'ace_core = "_"', `ace_core = "${account.accountAddress.toStringLong()}"`,
        ));
        await publishMovePackage(packageDir, ed25519PrivateKeyHex(account));
        return account;
    } finally {
        rmSync(packageDir, { recursive: true, force: true });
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
        const core = await publishCore();
        const coreAddr = core.accountAddress.toStringLong();
        ace = await setupAceNetworkAndWorkers({
            adminAccount: admin, totalWorkers: 5, epoch0WorkerIndices: [0, 1, 2, 3, 4],
            epoch0Threshold: 3, fundAccount,
            stateStoreDir: makeStateStoreDir(),
        });
        const voters = ace.epoch0WorkerAccounts;
        const [proposer, voter2, voter3, voter4, voter5] = voters as [Account, Account, Account, Account, Account];
        const proposerAddr = proposer.accountAddress.toStringLong();
        const aptos = createAptos();
        const call = (signer: Account, name: string, args: unknown[]) =>
            submitTxn({ signer, entryFunction: `${coreAddr}::core::${name}`, args });
        const view = (name: string, args: string[] = []) => aptos.view({
            payload: { function: `${coreAddr}::core::${name}`, functionArguments: args },
        });
        assertTxnSuccess(await call(core, 'initialize', [
            voters.map((account) => account.accountAddress.toStringLong()),
            initial.addr.toStringLong(), Array.from(initial.manifestDigest),
        ]), 'initialize Core independently');
        const expiration = async (seconds: number) =>
            (BigInt((await aptos.getLedgerInfo()).ledger_timestamp) + BigInt(seconds) * 1_000_000n).toString();
        const propose = async (release: Release, expiresAt?: string) => {
            assertTxnSuccess(await call(proposer, 'propose_release', [
                release.addr.toStringLong(), Array.from(release.manifestDigest), expiresAt ?? await expiration(90),
            ]), 'propose release');
            return String((await view('proposal_id', [proposerAddr]))[0]);
        };
        const approve = async (id: string) => {
            assertTxnSuccess(await call(voter2, 'approve_proposal', [proposerAddr, id]), 'second vote');
            assertTxnSuccess(await call(voter3, 'approve_proposal', [proposerAddr, id]), 'third vote');
            assertReleaseAbort(await activate(id), 'E_NO_QUORUM');
            assertTxnSuccess(await call(voter4, 'approve_proposal', [proposerAddr, id]), 'fourth vote');
        };
        const activate = (id: string) => call(alice, 'execute_proposal', [proposerAddr, id]);
        const active = async () => {
            const [address] = await view('active_version');
            return AccountAddress.fromString(String(address)).toStringLong();
        };

        await waitForPqKeys(ace.adminAccountAddress, ace.workerAccounts);
        const contractId = await deployOriginContract(admin);
        const keypairId = await runPqDkg({
            approvers: voters.slice(0, 3), adminAddr, adminAccountAddress: ace.adminAccountAddress,
            expectedSecretsCountAfter: 1,
        });
        await sleep(10_000);
        const label = new TextEncoder().encode('release-upgrade');
        const deployment = new AceDeployment({ ...ace.aceDeployment, coreAddr: core.accountAddress });
        const derive = (nonce: string) => pqDerive({
            aceDeployment: deployment, keypairId, contractId, label, owner: alice, nonce,
        });

        const beforeEpoch = (await getNetworkState(admin.accountAddress)).unwrapOrThrow('ACE state').epoch;
        assert(await active() === initial.addr.toStringLong(), 'expected initial release');
        const before = Buffer.from(await derive('release-initial'));

        const expiresAt = await expiration(10);
        const expired = await propose(target, expiresAt);
        await waitFor('proposal expiry', async () =>
            BigInt((await aptos.getLedgerInfo()).ledger_timestamp) >= BigInt(expiresAt), 30_000, 250);
        assertReleaseAbort(await activate(expired), 'E_STALE_PROPOSAL');
        assertTxnSuccess(await call(alice, 'clear_stale_proposal', [proposerAddr, expired]), 'clear expired proposal');
        assert(before.equals(await derive('release-after-expiry')), 'expiry must preserve serving');

        const id = await propose(target);
        assertReleaseAbort(await activate(id), 'E_NO_QUORUM');
        await approve(id);
        assertTxnSuccess(await activate(id), 'activate target');
        const afterEpoch = (await getNetworkState(admin.accountAddress)).unwrapOrThrow('ACE state').epoch;
        assert(afterEpoch === beforeEpoch && await active() === target.addr.toStringLong(),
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
        const staleId = await propose(initial);
        await approve(staleId);
        const nextCommittee = [proposer, voter2, voter3, voter5, alice]
            .map((member) => member.accountAddress.toStringLong());
        const committeeProposer = voter2.accountAddress.toStringLong();
        assertTxnSuccess(await call(voter2, 'propose_committee', [nextCommittee, await expiration(90)]),
            'propose new Core committee');
        const committeeId = String((await view('proposal_id', [committeeProposer]))[0]);
        for (const voter of [proposer, voter3, voter4]) {
            assertTxnSuccess(await call(voter, 'approve_proposal', [committeeProposer, committeeId]),
                'approve Core committee');
        }
        assertTxnSuccess(await call(alice, 'execute_proposal', [committeeProposer, committeeId]), 'replace Core committee');
        const [committeeEpoch, members] = await view('committee');
        assert(String(committeeEpoch) === '1' && Array.isArray(members) &&
            members.map((member) => AccountAddress.fromString(String(member)).toStringLong()).join(',') === nextCommittee.join(','),
            'Core should hold its new committee');
        assertReleaseAbort(await activate(staleId), 'E_STALE_PROPOSAL');
        const nextId = await propose(initial);
        assertReleaseAbort(await call(voter4, 'approve_proposal', [proposerAddr, nextId]), 'E_NOT_COMMITTEE');
        assert(before.equals(await derive('release-new-committee')), 'Core committee rotation must preserve the PQ output');
        log('Independent Core quorum, activation, expiry, recovery, and committee rotation passed.');
    } finally {
        cleanupScenario(ace?.workers ?? [], localnet);
    }
}

main().catch((error) => {
    console.error('Test failed:', error);
    process.exitCode = 1;
});
