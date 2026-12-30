// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** Funding of a new node account: it pays for its own transactions unless a gas station sponsors them. */

const OCTAS_PER_APT = 100_000_000n;

export function detectAptosNetwork(rpcUrl: string): 'localnet' | 'devnet' | 'testnet' | 'mainnet' | 'shelbynet' | 'shelby-private-beta' | 'other' {
    if (/localhost|127\.0\.0\.1/.test(rpcUrl)) return 'localnet';
    if (/shelbynet/.test(rpcUrl)) return 'shelbynet';
    if (/shelby-private-beta/.test(rpcUrl)) return 'shelby-private-beta';
    if (/devnet\.aptoslabs\.com/.test(rpcUrl))  return 'devnet';
    if (/testnet\.aptoslabs\.com/.test(rpcUrl)) return 'testnet';
    if (/mainnet\.aptoslabs\.com/.test(rpcUrl)) return 'mainnet';
    return 'other';
}

function aptFaucetUrl(rpcUrl: string): string | undefined {
    if (/localhost/.test(rpcUrl))    return rpcUrl.replace(/:\d+\/.*$/, ':8081');
    if (/127\.0\.0\.1/.test(rpcUrl)) return rpcUrl.replace(/:\d+\/.*$/, ':8081');
    if (/devnet\.aptoslabs\.com/.test(rpcUrl))  return 'https://faucet.devnet.aptoslabs.com';
    if (/testnet\.aptoslabs\.com/.test(rpcUrl)) return 'https://faucet.testnet.aptoslabs.com';
    return undefined;
}

async function getAptBalance(rpcUrl: string, addr: string, apiKey?: string): Promise<bigint> {
    // Use the unified `0x1::coin::balance` view function rather than reading the
    // legacy `0x1::coin::CoinStore<AptosCoin>` resource directly. Modern testnet
    // and mainnet faucets credit APT via the fungible-asset accounting model,
    // which lives in a separate object — the legacy CoinStore resource may never
    // be created. The view function transparently sums both models.
    try {
        const headers: HeadersInit = {
            'Content-Type': 'application/json',
            ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
        };
        const res = await fetch(`${rpcUrl}/view`, {
            method: 'POST',
            headers,
            body: JSON.stringify({
                function: '0x1::coin::balance',
                type_arguments: ['0x1::aptos_coin::AptosCoin'],
                arguments: [addr],
            }),
            signal: AbortSignal.timeout(5000),
        });
        if (!res.ok) return 0n;
        const data = await res.json() as [string];
        return BigInt(data[0]);
    } catch {
        return 0n;
    }
}

export async function ensureAccountFunded(
    rpcUrl: string, accountAddr: string, apiKey?: string, gasStationKey?: string,
): Promise<void> {
    if (gasStationKey) return;

    const network = detectAptosNetwork(rpcUrl);
    const faucet  = aptFaucetUrl(rpcUrl);

    if (network === 'localnet' || network === 'devnet') {
        if (faucet) {
            process.stderr.write('\nFunding account with 10 APT via faucet...');
            try {
                const res = await fetch(
                    `${faucet}/mint?address=${accountAddr}&amount=${10n * OCTAS_PER_APT}`,
                    { method: 'POST', signal: AbortSignal.timeout(5000) },
                );
                if (res.ok) { process.stderr.write(' ✓\n'); return; }
            } catch { /* fall through */ }
            process.stderr.write(' ✗  (faucet unreachable — fund manually before registering)\n');
        }
        return;
    }

    if (network !== 'testnet' && network !== 'mainnet' && network !== 'shelbynet' && network !== 'shelby-private-beta') return;

    console.log();
    if (network === 'testnet' && faucet) {
        console.log('Fund your account using the testnet faucet:');
        console.log(`  curl -X POST '${faucet}/mint?address=${accountAddr}&amount=1000000000'\n`);
    } else {
        console.log(`Fund your account (${accountAddr}) with APT to cover transaction fees.\n`);
    }

    process.stderr.write('Waiting for account to receive APT...');
    while (true) {
        const bal = await getAptBalance(rpcUrl, accountAddr, apiKey);
        if (bal > 0n) {
            const apt = (Number(bal) / Number(OCTAS_PER_APT)).toFixed(4);
            process.stderr.write(` ✓  (${apt} APT)\n`);
            return;
        }
        await new Promise(r => setTimeout(r, 2000));
        process.stderr.write('.');
    }
}

/** Networks where the CLI waits for someone to fund a fresh account. */
export function needsManualFunding(rpcUrl: string): boolean {
    const network = detectAptosNetwork(rpcUrl);
    return network === 'testnet' || network === 'mainnet' || network === 'shelbynet' || network === 'shelby-private-beta';
}
