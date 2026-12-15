// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress, Aptos, postAptosFullNode, type ViewFunctionJsonPayload } from "@aptos-labs/ts-sdk";
import { hexToBytes } from "@noble/hashes/utils";
import * as pke from "../pke";
import { DiscoveryViewV0, SnapshotChainReader } from "./discovery";

type Labels = { current: bigint; previous: bigint; pending: bigint };

type VersionedSnapshot = {
    discovery: DiscoveryViewV0;
    labels: Labels;
    pqKeys: Map<string, pke.EncryptionKey>;
};

async function getVersionedSnapshot(aptos: Aptos, core: AccountAddress): Promise<VersionedSnapshot> {
    const read = (fn: string, ledgerVersion?: string) =>
        postAptosFullNode<ViewFunctionJsonPayload, unknown[]>({
            aptosConfig: aptos.config,
            originMethod: "view",
            path: "view",
            params: { ledger_version: ledgerVersion },
            body: { function: fn, type_arguments: [], arguments: [] },
        });

    const coreFunction = `${core.toStringLong()}::core::active_version`;
    // Browser fullnodes may omit the CORS exposure for X-APTOS-LEDGER-VERSION.
    // In that environment, obtain the version up front and still make just two view calls.
    const browserVersion = typeof window === "undefined" ? undefined : (await aptos.getLedgerInfo()).ledger_version;
    const route = await read(coreFunction, browserVersion);
    const ledgerVersion: unknown = browserVersion ?? route.headers["x-aptos-ledger-version"];
    if (typeof ledgerVersion !== "string" || !/^\d+$/.test(ledgerVersion)) {
        throw new Error("ACE: Core view response is missing its ledger version");
    }

    const [address] = route.data;
    if (typeof address !== "string") throw new Error("ACE: malformed Core active_version result");
    const versionAddr = AccountAddress.fromString(address);
    const response = await read(`${versionAddr.toStringLong()}::client_view::snapshot_v1`, ledgerVersion);
    const [bytes, current, previous, pending, rawKeys] = response.data;
    if (typeof bytes !== "string" || typeof current !== "string" || typeof previous !== "string"
        || typeof pending !== "string" || !Array.isArray(rawKeys)) {
        throw new Error("ACE: malformed release snapshot_v1 result");
    }

    const discovery = DiscoveryViewV0.fromBytes(hexToBytes(bytes.replace(/^0x/, "")));
    const labels = { current: BigInt(current), previous: BigInt(previous), pending: BigInt(pending) };
    const nodes = discovery.state.curNodes;
    if (rawKeys.length !== (labels.current === 0n ? 0 : nodes.length)) {
        throw new Error("ACE: release snapshot PQ keys do not match committee slots");
    }

    const pqKeys = new Map<string, pke.EncryptionKey>();
    rawKeys.forEach((hex, slot) => {
        if (typeof hex !== "string") throw new Error("ACE: malformed release snapshot PQ key");
        const keyBytes = hexToBytes(hex.replace(/^0x/, ""));
        if (keyBytes.length === 0) return;
        const node = nodes[slot]!.toStringLong();
        const key = pke.EncryptionKey.fromBytes(keyBytes)
            .unwrapOrThrow(`ACE: parse release snapshot PQ key for ${node}`);
        pqKeys.set(node, key);
    });
    return { discovery, labels, pqKeys };
}

/** Binds every read for a request to the same active release and ledger version. */
export class VersionedChainReader extends SnapshotChainReader {
    private readonly getVersionedSnapshot: () => Promise<VersionedSnapshot>;

    constructor(aptos: Aptos, core: AccountAddress) {
        let pending: Promise<VersionedSnapshot> | undefined;
        const load = () => pending ??= getVersionedSnapshot(aptos, core);
        super(async () => (await load()).discovery);
        this.getVersionedSnapshot = load;
    }

    async pqKeyLabels(): Promise<Labels> {
        return (await this.getVersionedSnapshot()).labels;
    }

    async workerPqKey(addr: string, label: bigint): Promise<pke.EncryptionKey> {
        const { labels, pqKeys } = await this.getVersionedSnapshot();
        const key = label === labels.current ? pqKeys.get(AccountAddress.fromString(addr).toStringLong()) : undefined;
        if (key === undefined) throw new Error(`ACE: no release snapshot PQ key for ${addr} under label ${label}`);
        return key;
    }
}
