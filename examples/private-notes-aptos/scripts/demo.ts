// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * The private-notes app against a running ACE network: derive the user's notes secret, seal a
 * note, derive the secret again in a new session and open the note.
 *
 * Environment (all required):
 *   ACE_API          fullnode URL of the chain the network runs on, e.g. http://localhost:8080/v1
 *   ACE_CORE         the deployment's core address
 *   ACE_KEYPAIR_ID   a PQ PRF secret of the network (`ace network-status` lists them)
 *   APP_ADDRESS      where `private_notes` is published
 *   APP_CHAIN_ID     chain id of the app's chain (4 on a localnet)
 *   USER_PRIVATE_KEY the user's Ed25519 private key (hex); use a test account
 */

import { Account, AccountAddress, Ed25519PrivateKey } from '@aptos-labs/ts-sdk';
import * as ACE from '@aptos-labs/ace-sdk';
import { createHash } from 'node:crypto';

import { deriveNotesSecret, openNote, sealNote, type NotesApp } from '../src';

function env(name: string): string {
    const v = process.env[name];
    if (!v) throw new Error(`set ${name} (see the header of scripts/demo.ts)`);
    return v;
}

async function main(): Promise<void> {
    const app: NotesApp = {
        aceDeployment: new ACE.AceDeployment({
            apiEndpoint: env('ACE_API'),
            contractAddr: AccountAddress.fromString(env('ACE_CORE')),
        }),
        keypairId: AccountAddress.fromString(env('ACE_KEYPAIR_ID')),
        chainId: Number(env('APP_CHAIN_ID')),
        appAddress: AccountAddress.fromString(env('APP_ADDRESS')),
    };
    const user = Account.fromPrivateKey({ privateKey: new Ed25519PrivateKey(env('USER_PRIVATE_KEY')) });
    console.log(`user ${user.accountAddress.toStringLong()}`);
    const secret = await deriveNotesSecret(app, user);
    console.log(`notes secret fingerprint: ${createHash('sha3-256').update(secret).digest('hex').slice(0, 16)}`);
    const sealed = await sealNote(secret, 'hello from private-notes');
    const text = await openNote(await deriveNotesSecret(app, user), sealed);
    console.log(`sealed ${sealed.length} bytes, opened with a secret derived again: "${text}"`);
}

main().catch((e) => {
    console.error(e instanceof Error ? e.message : e);
    process.exit(1);
});
