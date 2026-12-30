// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Client side of the private-notes app (`contract/sources/private_notes.move`): each Aptos
 * account gets its own 32-byte notes secret from the ACE post-quantum PRF, and only that
 * account can get it.
 */

import { AccountAddress, Ed25519Account, Serializer } from '@aptos-labs/ts-sdk';
import * as ACE from '@aptos-labs/ace-sdk';

export const MODULE_NAME = 'private_notes';
const encoder = new TextEncoder();
const LABEL_PREFIX = encoder.encode('private-notes/v1/');
const PROOF_DOMAIN = encoder.encode('ACE-EXAMPLE-PRIVATE-NOTES-v1');

/** Where the app runs and which ACE secret it derives from. */
export interface NotesApp {
    /** The ACE network: a fullnode URL and the deployment's core address. */
    aceDeployment: ACE.AceDeployment;
    /** The PQ PRF secret (`keypair_id`). */
    keypairId: AccountAddress;
    /** Chain id of the chain the app's module is on. */
    chainId: number;
    /** The address the `private_notes` module is published at. */
    appAddress: AccountAddress;
}

/** The label of `user`'s secret: `"private-notes/v1/" ‖ address` (49 bytes). */
export function labelOf(user: AccountAddress): Uint8Array {
    const label = new Uint8Array(LABEL_PREFIX.length + 32);
    label.set(LABEL_PREFIX);
    label.set(user.toUint8Array(), LABEL_PREFIX.length);
    return label;
}

/** What the user signs: `BCS(domain) ‖ app address ‖ BCS(label) ‖ response_enc_key`. */
export function proofMessage(appAddress: AccountAddress, label: Uint8Array, responseEncKey: Uint8Array): Uint8Array {
    const s = new Serializer();
    s.serializeBytes(PROOF_DOMAIN);
    appAddress.serialize(s);
    s.serializeBytes(label);
    s.serializeFixedBytes(responseEncKey);
    return s.toUint8Array();
}

/** The proof the app accepts: the user's public key ‖ their signature over `proofMessage`. */
export function prove(user: Ed25519Account, appAddress: AccountAddress, label: Uint8Array, responseEncKey: Uint8Array): Uint8Array {
    const signature = user.sign(proofMessage(appAddress, label, responseEncKey)).toUint8Array();
    const proof = new Uint8Array(32 + signature.length);
    proof.set(user.publicKey.toUint8Array());
    proof.set(signature, 32);
    return proof;
}

export function contractId(app: NotesApp): ACE.ContractID {
    return ACE.ContractID.newAptos({ chainId: app.chainId, moduleAddr: app.appAddress, moduleName: MODULE_NAME });
}

/** A derivation session for `label`, with a fresh response key (and `fetch` for the requests to
 *  the nodes, if given). */
export function newSession(app: NotesApp, label: Uint8Array, fetch?: typeof globalThis.fetch): Promise<ACE.PQPRF_Aptos.DerivationSession> {
    const { aceDeployment, keypairId } = app;
    return ACE.PQPRF_Aptos.DerivationSession.create({ aceDeployment, keypairId, contractId: contractId(app), label, fetch });
}

/** `user`'s notes secret (32 bytes). The same on every call, from any device. */
export async function deriveNotesSecret(app: NotesApp, user: Ed25519Account): Promise<Uint8Array> {
    const label = labelOf(user.accountAddress);
    const session = await newSession(app, label);
    return session.derive(prove(user, app.appAddress, label, session.getResponseEncKey()));
}
