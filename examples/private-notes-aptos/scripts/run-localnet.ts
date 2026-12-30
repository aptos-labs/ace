// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * The private-notes app end to end on a local post-quantum ACE network, built with the
 * repository's scenario helpers (`scenarios/common`):
 *
 * 1. Localnet, the ACE core and one ACE contract, a committee of 4 nodes.
 * 2. The committee creates one PQ PRF secret (a DKG).
 * 3. The app contract is published.
 * 4. Alice derives her notes secret and seals a note; later, in a new session, she derives it
 *    again and opens the note.
 * 5. Bob signs a request for Alice's label with his own key: every node refuses.
 * 6. A proof Alice made, sent with another response key (what a node that saw it could try):
 *    every node refuses.
 * 7. Bob derives his own secret: it differs from Alice's and does not open her note.
 *
 * Everything it starts is stopped at the end.
 */

import { Account, Ed25519Account } from '@aptos-labs/ts-sdk';
import * as path from 'path';
import { fileURLToPath } from 'url';

import { setupPqNetwork, type PqNetwork } from '../../../scenarios/common/ace-network';
import { publishMovePackage } from '../../../scenarios/common/ace/deploy';
import { fundAccount } from '../../../scenarios/common/chain';
import { CHAIN_ID } from '../../../scenarios/common/config';
import { assert, cleanupScenario, log, runScenario, sameBytes, sleep, step } from '../../../scenarios/common/helpers';
import { runPqDkg } from '../../../scenarios/common/pq';
import { expectHookRefuses } from '../../../scenarios/common/pq-derive';
import { deriveNotesSecret, labelOf, newSession, openNote, prove, sealNote, type NotesApp } from '../src';

const CONTRACT_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'contract');
const COMMITTEE = [0, 1, 2, 3];

let net: PqNetwork | undefined;

async function setUp(): Promise<NotesApp> {
    step(1, 'Local ACE network: core, one ACE contract, 4 nodes');
    net = await setupPqNetwork({ totalWorkers: COMMITTEE.length, genesisCommittee: COMMITTEE });
    step(2, 'The committee creates a PQ PRF secret');
    const keypairId = await runPqDkg(net);
    step(3, 'Publish the private-notes app contract');
    const admin = net.actors.appAdmin;
    await publishMovePackage({ packageDir: CONTRACT_DIR, signer: admin, namedAddresses: { app: admin.accountAddress } });
    return { aceDeployment: net.aceDeployment, keypairId, chainId: CHAIN_ID, appAddress: admin.accountAddress };
}

async function newUser(): Promise<Ed25519Account> {
    const user = Account.generate();
    await fundAccount(user.accountAddress);
    return user;
}

/** One derivation for `user`, and whether every node answered it with a partial (HTTP 200). */
async function deriveAndCount(app: NotesApp, user: Ed25519Account): Promise<{ secret: Uint8Array; allServed: boolean }> {
    const statuses: Promise<number>[] = [];
    const counting: typeof fetch = (input, init) => {
        const resp = fetch(input, init);
        statuses.push(resp.then((r) => r.status, () => 0));
        return resp;
    };
    const label = labelOf(user.accountAddress);
    const session = await newSession(app, label, counting);
    const secret = await session.derive(prove(user, app.appAddress, label, session.getResponseEncKey()));
    const served = await Promise.all(statuses);
    return { secret, allServed: served.length === COMMITTEE.length && served.every((s) => s === 200) };
}

/** The nodes load a new secret's shares and keys a few seconds after the epoch change: retry
 *  until every node serves it, so that the refusals below come from the app's view alone. */
async function firstDerivation(app: NotesApp, user: Ed25519Account, timeoutMs = 120_000): Promise<Uint8Array> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
        const got = await deriveAndCount(app, user).catch((e: unknown) => String(e));
        if (typeof got !== 'string' && got.allServed) return got.secret;
        if (Date.now() + 5_000 > deadline) {
            throw new Error(`not every node serves the secret: ${typeof got === 'string' ? got.slice(0, 300) : 'some nodes still refuse'}`);
        }
        log('not every node serves the new secret yet, retrying in 5 s');
        await sleep(5_000);
    }
}

async function aliceKeepsANote(app: NotesApp, alice: Ed25519Account): Promise<{ secret: Uint8Array; sealed: Uint8Array }> {
    step(4, 'Alice seals a note, then opens it with a secret derived again');
    const secret = await firstDerivation(app, alice);
    const sealed = await sealNote(secret, 'the wifi password is hunter2');
    const again = await deriveNotesSecret(app, alice);
    assert(sameBytes(again, secret), 'the notes secret is the same in every session');
    const text = await openNote(again, sealed);
    assert(text === 'the wifi password is hunter2', `opened note: ${text}`);
    return { secret, sealed };
}

async function othersAreRefused(app: NotesApp, alice: Ed25519Account, bob: Ed25519Account, aliceSecret: Uint8Array): Promise<void> {
    const n = COMMITTEE.length;
    const aliceLabel = labelOf(alice.accountAddress);
    step(5, "Bob asks for Alice's secret with his own signature: refused");
    const bobsTry = await newSession(app, aliceLabel);
    await expectHookRefuses(bobsTry, prove(bob, app.appAddress, aliceLabel, bobsTry.getResponseEncKey()), n);
    step(6, "Alice's proof replayed with another response key: refused");
    const seen = await newSession(app, aliceLabel);
    const seenProof = prove(alice, app.appAddress, aliceLabel, seen.getResponseEncKey());
    assert(sameBytes(await seen.derive(seenProof), aliceSecret), 'the proof works with its own response key');
    await expectHookRefuses(await newSession(app, aliceLabel), seenProof, n);
}

async function bobHasHisOwn(app: NotesApp, alice: Ed25519Account, bob: Ed25519Account, sealed: Uint8Array): Promise<void> {
    step(7, "Bob's own secret differs from Alice's and does not open her note");
    const bobs = await deriveNotesSecret(app, bob);
    assert(!sameBytes(bobs, await deriveNotesSecret(app, alice)), 'Alice and Bob have different secrets');
    const opened = await openNote(bobs, sealed).then(() => true, () => false);
    assert(!opened, "Bob's secret must not open Alice's note");
}

async function main(): Promise<void> {
    const app = await setUp();
    const [alice, bob] = [await newUser(), await newUser()];
    const { secret, sealed } = await aliceKeepsANote(app, alice);
    await othersAreRefused(app, alice, bob, secret);
    await bobHasHisOwn(app, alice, bob, sealed);
    console.log('\nprivate-notes: all steps passed');
}

await runScenario(main, () => cleanupScenario(net?.processes ?? [], net?.localnetProc));
