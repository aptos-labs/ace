// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Fresh v6 bootstrap through the real native multisig VM path.
 *
 * M0's owners are the initial service committee. Every package publication
 * and the E0 proposal must receive the same 2-of-3 approvals. The test uses
 * the unsigned payloads produced by the operator CLI, then hands off E0 to a
 * new committee M1 with one node shared by both epochs. One E0 secret is
 * retained in E1, while the other remains available only through E0 grace.
 */

import { Account, AccountAddress, Deserializer } from '@aptos-labs/ts-sdk';
import * as ace from '@aptos-labs/ace-sdk';
import { execFileSync, type ChildProcess } from 'child_process';

import { buildV6BootstrapPlan } from '../cli/src/commands/v6-bootstrap.js';
import { buildV6GovernancePayload } from '../cli/src/commands/v6-governance.js';
import {
    assertTxnSuccess, createAptos, ed25519PrivateKeyHex, fundAccount,
    log, setupBaseAceActors, startLocalnet, submitTxn, waitFor,
} from './common/helpers.js';
import { buildRustWorkspace, spawnNetworkNode, spawnNetworkNodeSplit } from './common/network-clients.js';
import { CHAIN_ID, LOCALNET_URL } from './common/config.js';
import {
    deployAndInitAccessControl, domainForBlob, encryptForAccessControl, registerAllowlistBlob,
} from './common/access-control-app.js';
import { buildAptosWalletFullMessage } from './common/aptos-wallet-message.js';

const THRESHOLD = 2;
const COMMITTEE_SIZE = 3;
const SHARED_NODE_MAINTAINER_PORT = 19180;
const SHARED_NODE_HANDLER_URL = 'http://localhost:19080';

type EpochView = {
    address: string;
    epoch: number;
    phase: number;
    admin: string;
    secretSessions: string[];
    features: bigint;
    graceUntilMicros: bigint;
    readyNodes: boolean[];
};

type StateView = {
    active?: EpochView;
    initializing?: EpochView;
    grace?: EpochView;
    transition?: string;
    observedAtMicros: bigint;
};

async function view(functionId: `${string}::${string}::${string}`, args: any[]): Promise<unknown[]> {
    return createAptos().view({
        payload: { function: functionId, typeArguments: [], functionArguments: args },
    });
}

async function multisigNumber(multisig: string, name: 'next_sequence_number' | 'last_resolved_sequence_number'): Promise<number> {
    const [value] = await view(`0x1::multisig_account::${name}`, [multisig]);
    return Number(value);
}

async function splitMaintainerShareCounts(): Promise<Map<number, number>> {
    const response = await fetch(`http://127.0.0.1:${SHARED_NODE_MAINTAINER_PORT}/secrets`);
    if (!response.ok) throw new Error(`split maintainer /secrets returned HTTP ${response.status}`);
    const snapshot = await response.json() as { schema: string; shares: Array<{ epoch: number }> };
    if (snapshot.schema !== 'v1') throw new Error('unexpected split maintainer secrets schema');
    const counts = new Map<number, number>();
    for (const share of snapshot.shares) counts.set(share.epoch, (counts.get(share.epoch) ?? 0) + 1);
    return counts;
}

async function splitHandlerHealthy(): Promise<boolean> {
    const response = await fetch('http://127.0.0.1:19080/healthz');
    return response.ok;
}

function decodeEpoch(address: AccountAddress | undefined, bytes: Uint8Array | undefined): EpochView | undefined {
    if (!address && !bytes) return undefined;
    if (!address || !bytes) throw new Error('V1 state has mismatched epoch address and BCS');
    const d = new Deserializer(bytes);
    AccountAddress.deserialize(d); // network-controlled object signer
    const epoch = Number(d.deserializeU64());
    const phase = d.deserializeU8();
    const nodes = d.deserializeVector(AccountAddress);
    const threshold = Number(d.deserializeU64());
    const admin = AccountAddress.deserialize(d).toStringLong();
    const secretSessions = d.deserializeVector(AccountAddress).map(a => a.toStringLong());
    const features = d.deserializeU64();
    d.deserializeU64(); // duration
    d.deserializeU64(); // serving start
    d.deserializeOption(AccountAddress); // inbound transition
    d.deserializeOption(AccountAddress); // outbound transition
    const graceUntilMicros = d.deserializeU64();
    const readyCount = d.deserializeUleb128AsU32();
    const readyNodes = Array.from({ length: readyCount }, () => d.deserializeBool());
    if (nodes.length !== COMMITTEE_SIZE || threshold !== THRESHOLD || readyNodes.length !== nodes.length) {
        throw new Error(`E${epoch} committee or readiness bitmap differs from expected 2-of-3`);
    }
    return { address: address.toStringLong(), epoch, phase, admin, secretSessions, features, graceUntilMicros, readyNodes };
}

async function stateView(aceAddress: string): Promise<StateView> {
    const [hex] = await view(`${aceAddress}::network::state_view_v1_bcs`, []);
    if (typeof hex !== 'string') throw new Error('network::state_view_v1_bcs returned no BCS');
    const d = new Deserializer(Buffer.from(hex.replace(/^0x/, ''), 'hex'));
    const active = d.deserializeOption(AccountAddress);
    const initializing = d.deserializeOption(AccountAddress);
    const grace = d.deserializeOption(AccountAddress);
    const transition = d.deserializeOption(AccountAddress)?.toStringLong();
    const activeBytes = d.deserializeOption('bytes');
    const initializingBytes = d.deserializeOption('bytes');
    const graceBytes = d.deserializeOption('bytes');
    const observedAtMicros = d.deserializeU64();
    if (observedAtMicros === 0n) throw new Error('V1 state has no observation timestamp');
    return {
        active: decodeEpoch(active, activeBytes),
        initializing: decodeEpoch(initializing, initializingBytes),
        grace: decodeEpoch(grace, graceBytes),
        transition,
        observedAtMicros,
    };
}

async function executeMultisig(creator: Account, multisig: string): Promise<void> {
    // The Aptos CLI builds the native multisig transaction from the stored
    // proposal. A regular entry-function call to an ACE module would not set
    // transaction_context::is_multisig_payload_txn().
    try {
        execFileSync('aptos', [
            'multisig', 'execute', '--multisig-address', multisig,
            '--private-key', `0x${ed25519PrivateKeyHex(creator)}`,
            '--url', LOCALNET_URL, '--assume-yes',
        ], { stdio: 'pipe', maxBuffer: 16 * 1024 * 1024 });
    } catch {
        // Node's exec error includes its full argv, including the ephemeral SK.
        throw new Error(`native multisig execution failed for ${multisig}`);
    }
}

async function proposeApproveExecute(
    owners: Account[], multisig: string, payloadHex: string, checkQuorum: boolean,
): Promise<void> {
    const sequence = await multisigNumber(multisig, 'next_sequence_number');
    const payload = Uint8Array.from(Buffer.from(payloadHex.slice(2), 'hex'));
    assertTxnSuccess(await submitTxn({
        signer: owners[0]!,
        entryFunction: '0x1::multisig_account::create_transaction',
        args: [multisig, payload],
    }), `M0 proposal ${sequence}`);

    if (checkQuorum) {
        const [ready] = await view('0x1::multisig_account::can_be_executed', [multisig, sequence]);
        if (ready !== false) throw new Error(`M0 proposal ${sequence} was executable below quorum`);
    }

    assertTxnSuccess(await submitTxn({
        signer: owners[1]!,
        entryFunction: '0x1::multisig_account::approve_transaction',
        args: [multisig, sequence],
    }), `M0 approval ${sequence}`);

    if (checkQuorum) {
        const [ready] = await view('0x1::multisig_account::can_be_executed', [multisig, sequence]);
        if (ready !== true) throw new Error(`M0 proposal ${sequence} was not executable at quorum`);
    }

    await executeMultisig(owners[0]!, multisig);
    const resolved = await multisigNumber(multisig, 'last_resolved_sequence_number');
    if (resolved !== sequence) {
        throw new Error(`M0 proposal ${sequence} did not resolve (last=${resolved})`);
    }
}

async function main(): Promise<void> {
    const localnet = await startLocalnet();
    const nodeProcs: ChildProcess[] = [];
    try {
        // Publish the independent dapp ACL before E0 starts its 60-second
        // serving timer. The package's fixed admin address matches this
        // existing scenario fixture.
        const appActors = await setupBaseAceActors();
        const bob = Account.generate();
        await fundAccount(bob.accountAddress);
        await deployAndInitAccessControl(appActors.admin, appActors.adminAddr, appActors.adminKeyHex);
        await registerAllowlistBlob(createAptos(), appActors.alice, bob.accountAddress,
            appActors.adminAddr, 'v6-removed-secret');
        const removedSecretDomain = domainForBlob(appActors.alice, 'v6-removed-secret');

        const owners = Array.from({ length: COMMITTEE_SIZE }, () => Account.generate());
        const pkeKeys = await Promise.all(owners.map(() => ace.pke.keygen()));
        for (const owner of owners) await fundAccount(owner.accountAddress);

        const [nextAddress] = await view('0x1::multisig_account::get_next_multisig_account_address', [owners[0]!.accountAddress]);
        const multisig = String(nextAddress);
        log(`Create M0 ${multisig} with ${THRESHOLD}-of-${COMMITTEE_SIZE} committee owners.`);
        assertTxnSuccess(await submitTxn({
            signer: owners[0]!,
            entryFunction: '0x1::multisig_account::create_with_owners',
            args: [owners.slice(1).map(o => o.accountAddress), THRESHOLD, [], []],
        }), 'create M0');
        await fundAccount(AccountAddress.fromString(multisig));

        const [threshold] = await view('0x1::multisig_account::num_signatures_required', [multisig]);
        const [members] = await view('0x1::multisig_account::owners', [multisig]);
        if (Number(threshold) !== THRESHOLD || !Array.isArray(members) || members.length !== COMMITTEE_SIZE) {
            throw new Error('M0 owner set or quorum does not match the service committee');
        }

        log('Compile the actual v6 package sequence and unsigned M0 payloads.');
        const plan = buildV6BootstrapPlan({
            initial_multisig: multisig,
            seed_hex: '0x6163652d76362d7363656e6172696f',
            nodes: owners.map(o => o.accountAddress.toStringLong()),
            threshold: THRESHOLD,
            resharing_interval_secs: 60,
            initial_secret_requests: [
                { expected_usage: 2, note: 'v6 lifecycle retained secret' },
                { expected_usage: 2, note: 'v6 lifecycle removed secret' },
            ],
        });
        if (plan.steps.length !== 16) throw new Error(`Expected 16 M0 steps, got ${plan.steps.length}`);

        for (const step of plan.steps) {
            if (step.action === 'M0 start initial epoch') {
                for (let i = 0; i < owners.length; i++) {
                    assertTxnSuccess(await submitTxn({
                        signer: owners[i]!,
                        entryFunction: `${plan.ace_address}::worker_config::register_pke_enc_key`,
                        args: [pkeKeys[i]!.encryptionKey.toBytes()],
                    }), `register worker ${i}`);
                    assertTxnSuccess(await submitTxn({
                        signer: owners[i]!,
                        entryFunction: `${plan.ace_address}::worker_config::register_endpoint`,
                        args: [`http://localhost:${19080 + i}`],
                    }), `register worker endpoint ${i}`);
                }
            }
            log(`M0 step ${step.ordinal}/${plan.steps.length}: ${step.action}`);
            await proposeApproveExecute(owners, multisig, step.payload_hex, step.ordinal === 1);
        }

        // The initial epoch is installed as INIT by M0. Workers reconstruct
        // its DKG share and acknowledge readiness before network::touch may
        // mark it SERVING.
        const initial = await stateView(plan.ace_address);
        if (initial.active || initial.initializing?.epoch !== 0 || initial.initializing.admin !== multisig) {
            throw new Error('M0 bootstrap did not create E0 INIT under M0 governance');
        }
        await buildRustWorkspace();
        for (let i = 0; i < owners.length; i++) {
            const input = {
                runAs: owners[i]!,
                pkeDkHex: `0x${Buffer.from(pkeKeys[i]!.decryptionKey.toBytes()).toString('hex')}`,
                aceDeploymentAddr: plan.ace_address,
                port: 19080 + i,
            };
            if (i === 0) {
                const pair = spawnNetworkNodeSplit({ ...input, maintainerPort: SHARED_NODE_MAINTAINER_PORT });
                nodeProcs.push(pair.maintainer, pair.handler);
            } else {
                nodeProcs.push(spawnNetworkNode(input));
            }
        }
        await waitFor('E0 SERVING', async () => {
            const state = await stateView(plan.ace_address);
            return state.active?.epoch === 0 && state.active.phase === 1 && !state.initializing;
        }, 120_000, 1000);
        const e0 = (await stateView(plan.ace_address)).active!;
        if (e0.secretSessions.length !== 2) throw new Error('E0 did not install both DKG secrets');
        log('Native M0 multisig bootstrap and E0 activation passed.');

        // Capture a signed request while E0 is active. The SDK session keeps
        // E0's committee and secret session after E1 becomes current.
        const aceDeployment = new ace.AceDeployment({
            apiEndpoint: LOCALNET_URL,
            contractAddr: AccountAddress.fromString(plan.ace_address),
        });
        const removedKeypairId = AccountAddress.fromString(e0.secretSessions[1]!);
        const dappAddress = AccountAddress.fromString(appActors.adminAddr);
        const ciphertext = await encryptForAccessControl(
            aceDeployment, dappAddress, removedKeypairId, removedSecretDomain,
            new TextEncoder().encode('PING'),
        );
        const decryptionSession = await ace.IBE_Aptos.BasicDecryptionSession.create({
            aceDeployment,
            keypairId: removedKeypairId,
            chainId: CHAIN_ID,
            moduleAddr: dappAddress,
            moduleName: 'access_control',
            label: removedSecretDomain,
            ciphertext,
        });
        const message = await decryptionSession.getRequestToSign();
        const fullMessage = buildAptosWalletFullMessage({
            accountAddress: bob.accountAddress,
            chainId: CHAIN_ID,
            message,
            nonce: 'v6-removed-secret-grace',
        });
        const signedRequest = {
            userAddr: bob.accountAddress,
            publicKey: bob.publicKey,
            signature: bob.sign(fullMessage),
            fullMessage,
        };
        const perNodeRequest = (await decryptionSession.buildPerNodeRequest({
            ...signedRequest,
            targetEndpoint: SHARED_NODE_HANDLER_URL,
        })).unwrapOrThrow('build split-handler E0 request failed');
        if (perNodeRequest.epoch !== 0 || perNodeRequest.sdkIdx !== 0) {
            throw new Error('split-handler request did not target the E0 shared node');
        }

        // M1 replaces two owners but keeps owners[0]. That node has one
        // running network-node process and must run E0 HANDOFF and E1 INIT
        // epoch CLI instances concurrently during the shared transition.
        const newcomers = [Account.generate(), Account.generate()];
        const newPkeKeys = await Promise.all(newcomers.map(() => ace.pke.keygen()));
        for (const account of newcomers) await fundAccount(account.accountAddress);
        const m1Owners = [newcomers[0]!, owners[0]!, newcomers[1]!];
        const [nextM1Address] = await view('0x1::multisig_account::get_next_multisig_account_address', [newcomers[0]!.accountAddress]);
        const m1 = AccountAddress.fromString(String(nextM1Address)).toStringLong();
        assertTxnSuccess(await submitTxn({
            signer: newcomers[0]!,
            entryFunction: '0x1::multisig_account::create_with_owners',
            args: [m1Owners.slice(1).map(o => o.accountAddress), THRESHOLD, [], []],
        }), 'create M1');
        await fundAccount(AccountAddress.fromString(m1));
        for (let i = 0; i < newcomers.length; i++) {
            assertTxnSuccess(await submitTxn({
                signer: newcomers[i]!,
                entryFunction: `${plan.ace_address}::worker_config::register_pke_enc_key`,
                args: [newPkeKeys[i]!.encryptionKey.toBytes()],
            }), `register M1 newcomer ${i}`);
            assertTxnSuccess(await submitTxn({
                signer: newcomers[i]!,
                entryFunction: `${plan.ace_address}::worker_config::register_endpoint`,
                args: [`http://localhost:${19083 + i}`],
            }), `register M1 newcomer endpoint ${i}`);
        }

        log('M0 approves E0→E1 with M1 as next admin committee.');
        const config = {
            nodes: m1Owners.map(o => o.accountAddress.toStringLong()),
            threshold: THRESHOLD,
            epoch_duration_micros: 180_000_000,
            secrets_to_retain: [e0.secretSessions[0]!],
            new_secrets: [],
            description: 'v6 native committee handoff scenario',
            target_epoch: 0,
            next_admin_multisig: m1,
            features_to_activate: [1],
        };
        const payload = buildV6GovernancePayload('epoch-config', plan.ace_address, config);
        await proposeApproveExecute(owners, multisig, `0x${Buffer.from(payload).toString('hex')}`, true);

        const handoff = await stateView(plan.ace_address);
        if (handoff.active?.address !== e0.address || handoff.active.phase !== 2
            || handoff.initializing?.epoch !== 1 || handoff.initializing.phase !== 0
            || handoff.initializing.admin !== m1 || !handoff.transition || handoff.grace) {
            throw new Error('E0 HANDOFF and E1 INIT did not overlap under one transition');
        }

        // DKR requires at least two destination recipients. Start just one
        // newcomer alongside the shared node, so E1 cannot reach quorum
        // without that node running E1 INIT while it still runs E0 HANDOFF.
        for (let i = 0; i < 1; i++) {
            nodeProcs.push(spawnNetworkNode({
                runAs: newcomers[i]!,
                pkeDkHex: `0x${Buffer.from(newPkeKeys[i]!.decryptionKey.toBytes()).toString('hex')}`,
                aceDeploymentAddr: plan.ace_address,
                port: 19083 + i,
            }));
        }
        await waitFor('E1 SERVING and E0 GRACE', async () => {
            const state = await stateView(plan.ace_address);
            return state.active?.epoch === 1 && state.active.phase === 1
                && state.active.admin === m1 && state.active.features === 2n
                && state.active.readyNodes[1] === true
                && state.active.secretSessions.length === 1
                && state.active.secretSessions[0] !== e0.secretSessions[0]
                && state.grace?.address === e0.address && state.grace.phase === 3
                && state.grace.secretSessions.length === 2
                && !state.initializing && !state.transition;
        }, 240_000, 1000);
        nodeProcs.push(spawnNetworkNode({
            runAs: newcomers[1]!,
            pkeDkHex: `0x${Buffer.from(newPkeKeys[1]!.decryptionKey.toBytes()).toString('hex')}`,
            aceDeploymentAddr: plan.ace_address,
            port: 19084,
        }));
        const grace = (await stateView(plan.ace_address)).grace!;
        if (grace.graceUntilMicros <= BigInt(Date.now()) * 1000n) {
            throw new Error('E0 GRACE deadline was not in the future at E1 activation');
        }
        await waitFor('split shared node serves both E0 and E1 during grace', async () => {
            const shares = await splitMaintainerShareCounts();
            return shares.get(0) === 2 && shares.get(1) === 1 && await splitHandlerHealthy();
        }, 15_000, 300);

        // One authenticated request goes directly to the split public
        // handler, so threshold success from the other two E0 nodes cannot
        // mask a broken maintainer-to-handler share path.
        const graceResponse = await fetch(SHARED_NODE_HANDLER_URL, {
            method: 'POST', body: perNodeRequest.encReqHex,
        });
        await graceResponse.body?.cancel();
        if (graceResponse.status !== 200) {
            throw new Error(`split handler rejected the removed E0 secret during grace: HTTP ${graceResponse.status}`);
        }
        const decrypted = await decryptionSession.decryptWithProof(signedRequest);
        if (!decrypted.isOk || new TextDecoder().decode(decrypted.okValue!) !== 'PING') {
            throw new Error(`removed E0 secret failed to decrypt during grace: ${String(decrypted.errValue)}`);
        }
        log('Split handler served the removed E0 secret; SDK decrypted it during grace.');

        await waitFor('E0 GRACE retired', async () => {
            const state = await stateView(plan.ace_address);
            return state.active?.epoch === 1 && state.grace === undefined;
        }, 90_000, 1000);
        const [oldBytes] = await view(`${plan.ace_address}::epoch::get_session_bcs`, [e0.address]);
        if (typeof oldBytes !== 'string') throw new Error('E0 session disappeared after GRACE');
        const old = decodeEpoch(AccountAddress.fromString(e0.address), Buffer.from(oldBytes.replace(/^0x/, ''), 'hex'));
        if (old?.phase !== 4) throw new Error('E0 did not enter FINISHED after grace expiry');
        await waitFor('split shared node stops serving E0 after grace', async () => {
            const shares = await splitMaintainerShareCounts();
            return !shares.has(0) && shares.get(1) === 1 && await splitHandlerHealthy();
        }, 15_000, 300);
        const retiredResponse = await fetch(SHARED_NODE_HANDLER_URL, {
            method: 'POST', body: perNodeRequest.encReqHex,
        });
        await retiredResponse.body?.cancel();
        if (retiredResponse.status !== 404) {
            throw new Error(`split handler served the removed E0 secret after grace: HTTP ${retiredResponse.status}`);
        }
        log('E0 HANDOFF / E1 INIT, M1 activation, and E0 GRACE expiry passed.');
    } finally {
        for (const proc of nodeProcs) proc.kill('SIGTERM');
        localnet.kill('SIGTERM');
    }
}

main().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
