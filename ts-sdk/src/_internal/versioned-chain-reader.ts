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
    let route = await read(coreFunction);
    let ledgerVersion: unknown = route.headers["x-aptos-ledger-version"];
    if (typeof ledgerVersion !== "string" || !/^\d+$/.test(ledgerVersion)) {
        // Some browser RPC proxies do not expose the response header to JavaScript.
        const version = (await aptos.getLedgerInfo()).ledger_version;
        route = await read(coreFunction, version);
        ledgerVersion = version;
    }

    const [epoch, address] = route.data;
    if (typeof epoch !== "string" || typeof address !== "string" || typeof ledgerVersion !== "string") {
        throw new Error("ACE: malformed Core active_version result");
    }
    const versionAddr = AccountAddress.fromString(address);
    const response = await read(`${versionAddr.toStringLong()}::client_view::snapshot_v1`, ledgerVersion);
    const [bytes, current, previous, pending, rawKeys] = response.data;
    if (typeof bytes !== "string" || typeof current !== "string" || typeof previous !== "string"
        || typeof pending !== "string" || !Array.isArray(rawKeys)) {
        throw new Error("ACE: malformed release snapshot_v1 result");
    }

    const discovery = DiscoveryViewV0.fromBytes(hexToBytes(bytes.replace(/^0x/, "")));
    if (BigInt(discovery.state.epoch) !== BigInt(epoch)) {
        throw new Error("ACE: active release snapshot has a different epoch from Core");
    }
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
