// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Account, createResourceAddress, Serializer } from '@aptos-labs/ts-sdk';
import { pke } from '@aptos-labs/ace-sdk';

import { ACE_CONTRACTS } from './common/ace-network';
import { LOCALNET_URL, REPO_ROOT } from './common/config';
import {
    assert, assertTxnSuccess, cleanupScenario, createAptos, ed25519PrivateKeyHex, fundAccount,
    getNetworkState, prepareContractsPublishScratch, publishMovePackage, rmContractsPublishScratch,
    serializeProposedEpochConfig, startLocalnet, submitTxn, waitFor,
} from './common/helpers';

function buildPayload(dir: string, addr: string, name: string, code: string, dependsOn?: string) {
    mkdirSync(join(dir, 'sources'), { recursive: true });
    writeFileSync(join(dir, 'Move.toml'), [
        '[package]', `name = "${name}"`, 'version = "1.0.0"', '[addresses]', `ace = "${addr}"`,
        ...(dependsOn ? [`[dependencies.${dependsOn}]`, `local = "../${dependsOn}"`] : []),
    ].join('\n'));
    writeFileSync(join(dir, 'sources', 'code.move'), code);
    const json = join(dir, 'payload.json');
    execFileSync('aptos', ['move', 'build-publish-payload', '--package-dir', dir,
        '--json-output-file', json, '--skip-fetch-latest-git-deps', '--assume-yes'], { stdio: 'pipe' });
    const args = (JSON.parse(readFileSync(json, 'utf8')) as { args: [{ value: string }, { value: string[] }] }).args;
    const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex.replace(/^0x/, ''), 'hex'));
    const metadata = bytes(args[0].value);
    const modules = args[1].value.map(bytes);
    const bcs = new Serializer();
    bcs.serializeBytes(metadata);
    bcs.serializeU32AsUleb128(modules.length);
    for (const module of modules) bcs.serializeBytes(module);
    const digest = Array.from(createHash('sha3-256').update(bcs.toUint8Array()).digest());
    return { metadata, modules, digest };
}

async function main() {
    const localnet = await startLocalnet();
    const origin = Account.generate();
    const seed = new TextEncoder().encode('ace-upgrade-scenario');
    const address = createResourceAddress(origin.accountAddress, seed);
    const deployment = Account.fromPrivateKey({ privateKey: origin.privateKey, address });
    const addr = address.toStringLong();
    const scratch = prepareContractsPublishScratch(join(REPO_ROOT, 'contracts'), addr);
    const aptos = createAptos();
    type ModuleFunction = `${string}::${string}`;
    const call = (signer: Account, fn: ModuleFunction, args: unknown[] = []) =>
        submitTxn({ signer, entryFunction: `${addr}::${fn}`, args });
    const ok = async (signer: Account, fn: ModuleFunction, args: unknown[] = []) =>
        assertTxnSuccess(await call(signer, fn, args), fn);
    const view = (fn: ModuleFunction, args: Array<string | number> = []) => aptos.view({
        payload: { function: `${addr}::${fn}`, functionArguments: args },
    });
    const state = async () => (await getNetworkState(address)).unwrapOrThrow('network state');
    const touch = () => ok(origin, 'network::touch');
    const finishEpoch = async () => {
        const session = (await state()).epochChangeInfo?.sessionAddr.toStringLong();
        assert(session !== undefined, 'epoch change has started');
        for (let n = 0; n < 3; n++) await ok(origin, 'epoch_change::touch', [session]);
        await touch();
    };

    try {
        await fundAccount(origin.accountAddress);
        assertTxnSuccess(await submitTxn({
            signer: origin, entryFunction: '0x1::resource_account::create_resource_account',
            args: [Array.from(seed), []],
        }), 'create ACE resource account');
        await fundAccount(address);
        for (const folder of ACE_CONTRACTS) {
            await publishMovePackage(join(scratch.contractsDir, folder), ed25519PrivateKeyHex(origin), LOCALNET_URL, addr);
        }

        // The consumer cannot publish before the dependency introduces its new function.
        const packages = [
            buildPayload(join(scratch.tmpRoot, 'UpgradeBase'), addr, 'UpgradeBase',
                'module ace::upgrade_base { public fun value(): u64 { 42 } }'),
            buildPayload(join(scratch.tmpRoot, 'UpgradeConsumer'), addr, 'UpgradeConsumer',
                'module ace::upgrade_consumer { #[view] public fun value(): u64 { ace::upgrade_base::value() } }',
                'UpgradeBase'),
        ];
        for (const pkg of packages) {
            const cut = Math.ceil(pkg.metadata.length / 2);
            await ok(origin, 'package_storage::stage_chunk', [pkg.digest, '18446744073709551615', '0', Array.from(pkg.metadata.slice(0, cut))]);
            await ok(origin, 'package_storage::stage_chunk',
                [pkg.digest, '18446744073709551615', String(cut), Array.from(pkg.metadata.slice(cut))]);
            for (const [i, module] of pkg.modules.entries()) {
                await ok(origin, 'package_storage::stage_chunk', [pkg.digest, String(i), '0', Array.from(module)]);
            }
            await ok(origin, 'package_storage::seal', [pkg.digest]);
        }

        const workers = Array.from({ length: 7 }, () => Account.generate());
        for (const worker of workers) {
            await fundAccount(worker.accountAddress);
            const { encryptionKey } = await pke.keygen();
            await ok(worker, 'worker_config::register_pke_enc_key', [Array.from(encryptionKey.toBytes())]);
        }
        const initial = workers.slice(0, 5);
        const incoming = workers.slice(2);
        await ok(deployment, 'network::start_initial_epoch', [initial.map(w => w.accountAddress), 3, 30]);
        await ok(deployment, 'network::seal_upgrade_authority', [origin.accountAddress.toStringLong()]);
        const info = await aptos.getAccountInfo({ accountAddress: address });
        assert(BigInt(info.authentication_key) === 0n, 'the bootstrap key can no longer publish');

        const oldState = await state();
        const draft = serializeProposedEpochConfig(oldState, { nodes: incoming.map(w => w.accountAddress) });
        const deadline = BigInt((await aptos.getLedgerInfo()).ledger_timestamp) + 300_000_000n;
        await ok(workers[0]!, 'network::new_upgrade_proposal', [
            Array.from(draft), packages.map(() => origin.accountAddress.toStringLong()),
            packages.map(p => p.digest), [1], deadline.toString(),
        ]);
        const id = (await state()).proposals[0]!.votingSession.toStringLong();
        const [approvedPackages] = await view('network::proposal_upgrade', [id]);
        assert(Array.isArray(approvedPackages) && approvedPackages.length === 2, 'voters can inspect the ordered manifest');
        await ok(workers[1]!, 'voting::vote', [id]);
        await ok(workers[2]!, 'voting::vote', [id]);
        await touch();
        assert(!(await state()).isEpochChanging(), 'three votes fall short of the 4-of-5 governance quorum');

        await waitFor('automatic resharing', async () => {
            const ledger = await aptos.getLedgerInfo();
            return BigInt(ledger.ledger_timestamp) >= oldState.epochStartTimeMicros + oldState.epochDurationMicros;
        }, 60_000);
        await touch();
        await finishEpoch();
        const reshared = await state();
        assert(reshared.epoch === 1 && reshared.proposals[0]!.votingSession.toStringLong() === id
            && reshared.proposals[0]!.voteCount() === 3, 'automatic resharing preserves the proposal and votes');
        const acceptedCount = async () => (await view('network::manual_proposal_sequence', [id]))[0];
        assert(await acceptedCount() === '0', 'automatic resharing leaves the manual counter unchanged');

        // Both proposals can reach quorum before a touch picks the winning slot.
        await ok(workers[1]!, 'network::new_proposal', [
            Array.from(serializeProposedEpochConfig(reshared, { description: 'Other pending proposal' })),
        ]);
        const pending = (await state()).proposals[1]!.votingSession.toStringLong();
        await ok(workers[0]!, 'voting::vote', [pending]);
        await ok(workers[2]!, 'voting::vote', [pending]);
        await ok(workers[4]!, 'voting::vote', [pending]);
        await ok(workers[3]!, 'voting::vote', [id]);
        const approved = await state();
        assert(approved.proposals[0]!.votingPassed && approved.proposals[1]!.votingPassed,
            'both proposals have reached governance quorum');

        const checkPublication = async (expected: string) => {
            const [phase, , next, count] = await view('network::publication_progress');
            assert(phase === 1 && next === expected && count === '2', `expected package cursor ${expected}`);
            assert(!(await state()).isEpochChanging(), 'DKR must wait for both packages');
            assert((await view('network::feature_enabled', [1]))[0] === false, 'feature activates at handoff');
        };
        await touch();
        await checkPublication('1');
        assert(await acceptedCount() === '1', 'the first published package accepts the proposal');
        assert((await state()).proposals[1] === null, 'the competing proposal expires before any roster change');
        await aptos.getAccountModule({ accountAddress: address, moduleName: 'upgrade_base' });
        await touch();
        await checkPublication('2');
        assert(await acceptedCount() === '1', 'publishing the second package leaves the count unchanged');
        assert((await view('upgrade_consumer::value'))[0] === '42', 'the dependency shipped first');

        await touch();
        assert((await state()).isEpochChanging(), 'touch following the final publish starts the handoff');
        await finishEpoch();
        const result = await state();
        assert(result.epoch === 2 && result.curNodes[0]!.toStringLong() === workers[2]!.accountAddress.toStringLong(),
            'the approved committee becomes active');
        assert(result.activeProposals().length === 0 && await acceptedCount() === '1',
            'completing the handoff clears the winner without counting it again');
        const remainingWorker = workers[3]!;
        const staleVote = await aptos.transaction.build.simple({
            sender: remainingWorker.accountAddress,
            data: { function: `${addr}::voting::vote`, functionArguments: [pending] },
        });
        const [simulation] = await aptos.transaction.simulate.simple({
            signerPublicKey: remainingWorker.publicKey,
            transaction: staleVote,
        });
        assert(simulation?.success === false && simulation.vm_status.includes('E_SESSION_NOT_ACCEPTING_VOTES'),
            'an overlapping member cannot vote on the cancelled proposal');
        assert((await view('network::feature_enabled', [1]))[0] === true, 'handoff activates the feature');
        console.log('Cross-epoch retention, competing proposal cancellation, n-f approval, and staged publication passed.');
    } finally {
        cleanupScenario([], localnet);
        rmContractsPublishScratch(scratch);
    }
}

main().catch((error) => {
    console.error('Test failed:', error);
    process.exitCode = 1;
});
