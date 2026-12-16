// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * The example PQ PRF app (`scenarios/prf-label-keys`): its admin registers one Ed25519 public
 * key per label, and the app's `on_ace_prf_request(label, response_enc_key, proof)` accepts a
 * proof only if it is that key's signature over `BCS(label) ‖ response_enc_key`. The signature
 * covers the response key, so a node cannot replay a proof it saw with a key of its own.
 */

import { Account, Ed25519PrivateKey, Serializer } from '@aptos-labs/ts-sdk';
import * as ACE from '@aptos-labs/ace-sdk';
import * as path from 'path';

import { submitOk } from './chain';
import { CHAIN_ID, REPO_ROOT } from './config';
import { publishMovePackage } from './ace/deploy';

const MODULE = 'prf_label_keys';

/** Publish the app at `admin`'s account; returns its contract id. */
export async function deployPrfApp(admin: Account): Promise<ACE.ContractID> {
    await publishMovePackage({
        packageDir: path.join(REPO_ROOT, 'scenarios', 'prf-label-keys', 'contract'),
        signer: admin,
        namedAddresses: { admin: admin.accountAddress },
    });
    return ACE.ContractID.newAptos({ chainId: CHAIN_ID, moduleAddr: admin.accountAddress, moduleName: MODULE });
}

/** `set_label_key(label, key's public key)`: the holder of `key` may derive for `label`. */
export async function setLabelKey(admin: Account, label: Uint8Array, key: Ed25519PrivateKey): Promise<void> {
    const fn = `${admin.accountAddress.toStringLong()}::${MODULE}::set_label_key` as const;
    await submitOk(admin, fn, [label, key.publicKey().toUint8Array()]);
}

/** Publish the app and register a fresh key for each of `labels`; returns the contract id and
 *  the key. */
export async function setupPrfApp(admin: Account, labels: Uint8Array[]): Promise<{
    contractId: ACE.ContractID;
    labelKey: Ed25519PrivateKey;
}> {
    const contractId = await deployPrfApp(admin);
    const labelKey = Ed25519PrivateKey.generate();
    for (const label of labels) await setLabelKey(admin, label, labelKey);
    return { contractId, labelKey };
}

/** The message a proof signs: `BCS(label) ‖ response_enc_key`. */
export function proofMessage(label: Uint8Array, responseEncKey: Uint8Array): Uint8Array {
    const s = new Serializer();
    s.serializeBytes(label);
    s.serializeFixedBytes(responseEncKey);
    return s.toUint8Array();
}

/** The app's proof: `key`'s Ed25519 signature over `proofMessage(label, responseEncKey)`. */
export function labelProof(key: Ed25519PrivateKey, label: Uint8Array, responseEncKey: Uint8Array): Uint8Array {
    return key.sign(proofMessage(label, responseEncKey)).toUint8Array();
}
