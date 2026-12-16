// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { Account } from '@aptos-labs/ts-sdk';

/** A fresh node identity: its Aptos account. */
export interface NodeProfile {
    accountAddr: string;
    accountSk: string;
}

export async function generateProfile(): Promise<NodeProfile> {
    const account = Account.generate();
    const skHex = '0x' + Buffer.from((account.privateKey as { toUint8Array(): Uint8Array }).toUint8Array()).toString('hex');
    return { accountAddr: account.accountAddress.toStringLong(), accountSk: skHex };
}
