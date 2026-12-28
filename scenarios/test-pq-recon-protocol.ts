// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * PQ reconstruction on its own (`pq_recon`, protocols §6.4): four holders sum their shares of the
 * listed sharings, pull each other's aggregate shares, error-correct them and vote for the hash of
 * the value; f + 1 equal votes make it public. Each holder runs `network-node pq-recon`. The
 * inputs are what a DKR's old holders reconstruct from: a DKG output and the old segments of dual
 * VSS sessions, set up with `pq-dkg`, `pq-vss-dealer` and `pq-vss-recipient`.
 *
 * The scenario cannot know the dealt secrets, but values add up like the sharings: it checks that
 * the value of {DKG, mask 0, mask 1} is the value of {DKG} plus the value of {mask 0, mask 1}.
 *
 * 1. Localnet, the packages up to `pq-recon` and `pq-dkg`, four nodes; a scenario module whose
 *    entry function calls `pq_recon::new_session` (ACE creates one only inside `pq_dkr`).
 * 2. A DKG among the four nodes: secret r, every node stores its share.
 * 3. Nodes 0 and 1 each deal a dual VSS session (masks ρ0, ρ1) to old = new = the four nodes; both
 *    SUCCEED with every position ACKed.
 * 4. Reconstruction A of {DKG}: DONE with f + 1 = 2 equal votes and none for another hash; every
 *    holder serves the value at its peer endpoint, all the same, and its digest is the hash on
 *    chain. Value r.
 * 5. Reconstruction B of {mask 0, mask 1}, checked the same way. Each holder ACKed both sessions,
 *    more than f, so it serves its aggregate. Value ρ0 + ρ1.
 * 6. Reconstruction C of {DKG, mask 0, mask 1}, checked the same way: value r + ρ0 + ρ1, i.e. the
 *    value of A plus the value of B, element by element mod q.
 */

import { AccountAddress } from '@aptos-labs/ts-sdk';
import * as path from 'path';

import { publishMovePackage } from './common/ace/deploy';
import { submitOk } from './common/chain';
import { REPO_ROOT } from './common/config';
import { assert, cleanupScenario, log, runScenario, sameBytes, step, waitFor } from './common/helpers';
import { isSum, openingDigest, valueElements } from './common/pilvi-value';
import {
    addrsOf, createdSession, holderInfos, randomAddress, runDkg, setupProtocolTest, spawnProtocol, stopAll, waitForView,
    type ProtocolNode, type ProtocolTest,
} from './common/pq-protocols';
import { readReconSession, readVssSession, RECON_DONE, VSS_SUCCESS } from './common/pq-sessions';

const F = 1; // n = 4

let test: ProtocolTest | undefined;

/** Node `dealer` deals a dual session to old = new = every node; waits until it SUCCEEDS. */
async function dealMask(t: ProtocolTest, dealer: ProtocolNode): Promise<AccountAddress> {
    const created = await submitOk(t.admin, `${t.core.toStringLong()}::pq_vss::new_dual_session_entry`, [
        dealer.account.accountAddress, addrsOf(t.nodes), addrsOf(t.nodes), holderInfos([...t.nodes, ...t.nodes]),
    ]);
    const session = createdSession(created, 'pq_vss');
    const procs = [spawnProtocol(t, 'pq-vss-dealer', dealer, session), ...t.nodes.map((n) => spawnProtocol(t, 'pq-vss-recipient', n, session))];
    await waitForView(`${t.core.toStringLong()}::pq_vss::completed`, session, 'the dual VSS session to complete', 300_000);
    const s = await readVssSession(t.core, session);
    assert(s.stateCode === VSS_SUCCESS && s.acks.every(Boolean), `mask session ${session}: state ${s.stateCode}, acks ${JSON.stringify(s.acks)}`);
    await stopAll(procs);
    return session;
}

/** The value of reconstruction `id`, as holder `n` serves it at its peer endpoint. */
async function servedValue(n: ProtocolNode, id: AccountAddress): Promise<Uint8Array> {
    const url = `${n.peerEndpoint}/recons/${id.toStringLong().replace(/^0x/, '')}/reconstructed`;
    let value: Uint8Array | undefined;
    await waitFor(`${url} to serve the value`, async () => {
        const resp = await fetch(url).catch(() => undefined);
        if (resp?.ok) value = new Uint8Array(await resp.arrayBuffer());
        return value !== undefined;
    }, 60_000, 1_000);
    return value!;
}

/** Reconstruct the sum of `sources` among the four nodes; checks the votes and what every holder
 *  serves against the hash on chain. Returns the value's elements. */
async function reconstruct(t: ProtocolTest, sources: AccountAddress[], name: string): Promise<bigint[]> {
    const created = await submitOk(t.admin, `${t.core.toStringLong()}::pq_recon_session::new_session`, [
        addrsOf(t.nodes), sources, holderInfos(t.nodes),
    ]);
    const id = createdSession(created, 'pq_recon');
    log(`reconstruction ${name}: ${id.toStringLong()}`);
    const procs = t.nodes.map((n) => spawnProtocol(t, 'pq-recon', n, id));
    await waitForView(`${t.core.toStringLong()}::pq_recon::completed`, id, `reconstruction ${name} to complete`, 300_000);
    const r = await readReconSession(t.core, id);
    assert(r.stateCode === RECON_DONE && r.resultHash.length === 32, `reconstruction ${name}: state ${r.stateCode}`);
    const cast = r.votes.filter((v) => v.length > 0);
    assert(cast.length >= F + 1 && cast.every((v) => sameBytes(v, r.resultHash)), `reconstruction ${name}: ${cast.length} votes, not all for the result`);
    const served = await Promise.all(t.nodes.map((n) => servedValue(n, id)));
    served.forEach((v, i) => assert(sameBytes(openingDigest(id, v), r.resultHash), `reconstruction ${name}: node ${i} serves a value of another hash`));
    await stopAll(procs);
    log(`reconstruction ${name}: DONE with ${cast.length} equal votes; all four holders serve the value with the agreed hash`);
    return valueElements(served[0]!);
}

async function main(): Promise<void> {
    step(1, 'Localnet, the packages up to pq-recon and pq-dkg, four nodes; the pq_recon entry module');
    test = await setupProtocolTest(['pke', 'secret-usage', 'pq-vss', 'pq-recon', 'pq-dkg'], 4);
    const at = test.admin.accountAddress;
    await publishMovePackage({
        packageDir: path.join(REPO_ROOT, 'scenarios', 'pq-recon-session', 'contract'),
        signer: test.admin,
        namedAddresses: { scenario: at, ace: at, ace_core: at },
    });

    step(2, 'A DKG among the four nodes');
    const dkg = await runDkg(test, test.nodes, randomAddress());

    step(3, 'Nodes 0 and 1 deal a dual VSS session each (old = new = the four nodes)');
    const masks = [await dealMask(test, test.nodes[0]!), await dealMask(test, test.nodes[1]!)];

    step(4, 'Reconstruction A of {DKG}');
    const a = await reconstruct(test, [dkg], 'A');

    step(5, 'Reconstruction B of {mask 0, mask 1}');
    const b = await reconstruct(test, masks, 'B');

    step(6, 'Reconstruction C of {DKG, mask 0, mask 1}: value(A) + value(B)');
    const c = await reconstruct(test, [dkg, ...masks], 'C');
    assert(a.some((x, k) => x !== b[k]), 'A and B reconstruct different values');
    assert(isSum(a, b, c), 'value(C) is not value(A) + value(B) mod q');
    log('PQ reconstruction: three sessions DONE by f + 1 votes, every served value matches its hash, and the values add up.');
}

runScenario(main, () => {
    if (test) cleanupScenario(test.processes, test.localnet);
});
