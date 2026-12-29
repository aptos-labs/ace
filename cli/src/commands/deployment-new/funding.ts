// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress, type Aptos } from '@aptos-labs/ts-sdk';

import { CLI } from '../../cli-name.js';

async function waitForBalance(aptos: Aptos, addr: string): Promise<void> {
    const deadline = Date.now() + 30 * 60_000;
    while (Date.now() < deadline) {
        try {
            const octas = await aptos.getAccountAPTAmount({ accountAddress: AccountAddress.fromString(addr) });
            if (BigInt(octas) > 0n) return;
        } catch { /* the account may not exist yet */ }
        process.stdout.write('.');
        await new Promise(r => setTimeout(r, 5000));
    }
    throw new Error(`Timed out after 30 min waiting for ${addr} to be funded. Re-run \`${CLI} deployment new\` once the account has APT.`);
}

async function faucetFund(faucetUrl: string, addr: string, amountOctas = 100_000_000_000): Promise<void> {
    const resp = await fetch(`${faucetUrl}/mint?amount=${amountOctas}&address=${addr}`, { method: 'POST' });
    if (!resp.ok) {
        const body = await resp.text().catch(() => '<no body>');
        throw new Error(`Faucet ${faucetUrl} returned HTTP ${resp.status}. Body: ${body}`);
    }
}

/** Fund the operator from the faucet if there is one; otherwise wait for someone to send APT. */
export async function fundOperator(args: { aptos: Aptos; addr: string; network: string; faucet?: string; neededApt: number }): Promise<void> {
    if (args.faucet) {
        console.log(`Funding the operator account via faucet ${args.faucet} ...`);
        await faucetFund(args.faucet, args.addr);
        await waitForBalance(args.aptos, args.addr);
        console.log('  ✓ Operator funded.\n');
        return;
    }
    console.log(`The operator account needs APT: it publishes the core, funds the first contract's account`);
    console.log(`(which pays for publishing the contract packages) and sends the genesis transactions.`);
    console.log(`About ${args.neededApt} APT is enough on ${args.network}.`);
    console.log();
    console.log(`Send funds to:\n  ${args.addr}\n`);
    console.log('Polling for balance every 5s (Ctrl-C to abort, 30 min timeout)...');
    await waitForBalance(args.aptos, args.addr);
    console.log('\n  ✓ Operator balance detected — proceeding.\n');
}
