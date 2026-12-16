// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

// WorkerRequest::PqPrf client side (docs/auditor/wire-formats.md §2.9):
// - byte-for-byte against the Rust worker's fixture test-fixtures/pq-prf-wire-v1.json;
// - the DerivationSession flow end to end against fake chain reads and fake workers that answer
//   with the fixture's partials (honest, wrong, offline).

import { beforeEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { AccountAddress, Deserializer, Ed25519PublicKey, Ed25519Signature, Serializer } from "@aptos-labs/ts-sdk";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

import * as pke from "../src/pke";
import * as xwing from "../src/pke/xwing";
import * as pilvi from "../src/pilvi";

type Fixture = {
    n: number; t: number; f: number;
    epoch_change_hex: string;
    epoch_key_seed_hex: string;
    epoch_ek_bcs_hex: string;
    response_key_seed_hex: string;
    response_ek_bcs_hex: string;
    payload: {
        keypair_id_hex: string; epoch_change_hex: string; chain_id: number;
        module_addr_hex: string; module_name: string; label_hex: string; account_address_hex: string;
    };
    payload_bcs_hex: string;
    auth_proof_bcs_hex: string;
    webauthn_challenge_hex: string;
    derivation_input_hex: string;
    request_bcs_hex: string;
    request_ad_hex: string;
    request_eseed_hex: string;
    request_body_hex: string;
    response_ad_hex: string;
    responses: Array<{ slot: number; partial_hex: string; eseed_hex: string; body_hex: string }>;
    prf_value_hex: string;
    output_hex: string;
};

const fx: Fixture = JSON.parse(readFileSync(resolve(__dirname, "../../test-fixtures/pq-prf-wire-v1.json"), "utf8"));
/** The fixture's epoch-change id (current epoch change of the fake chain). */
const EPOCH_CHANGE = AccountAddress.fromString("0x" + fx.epoch_change_hex);

// Fake chain + workers for the session test. Installed through module mocks below.
const fake = {
    workers: [] as string[],
    behaviour: new Map<number, "honest" | "wrong" | "offline" | "wrong-slot">(),
};

/** BCS of `network::StateViewV1` for the fake chain: committee `fake.workers` (threshold 2), the
 *  fixture's PQ secret, no proposal, no running epoch change; current epoch change
 *  `EPOCH_CHANGE`, no previous one. */
function stateViewV1Hex(): string {
    const s = new Serializer();
    s.serializeU64(3); // epoch
    s.serializeU64(0); // epoch_start_time_micros
    s.serializeU64(0); // epoch_duration_micros
    s.serializeU32AsUleb128(fake.workers.length);
    fake.workers.forEach((w) => AccountAddress.fromString(w).serialize(s));
    s.serializeU64(2); // cur_threshold
    s.serializeU32AsUleb128(1); // secrets: one SecretInfo
    const kid = AccountAddress.fromString("0x" + fx.payload.keypair_id_hex);
    kid.serialize(s); // current_session
    kid.serialize(s); // keypair_id
    s.serializeU8(254); // scheme: GROUP_SCHEME_NONE
    s.serializeU64(16); // expected_usage
    s.serializeStr("pq");
    s.serializeU32AsUleb128(0); // proposals
    s.serializeU8(0); // epoch_change_info: none
    EPOCH_CHANGE.serialize(s); // pq_current_epoch_change
    AccountAddress.ZERO.serialize(s); // pq_previous_epoch_change
    s.serializeBool(false); // epoch_change_requires_pq_keys
    s.serializeBool(false); // epoch_change_failed
    return "0x" + bytesToHex(s.toUint8Array());
}

vi.mock("../src/_internal/common", async (importOriginal) => {
    const mod = await importOriginal<typeof import("../src/_internal/common")>();
    return {
        ...mod,
        getChainReader: () => ({
            networkState: async () => { throw new Error("PQ requests read the network state from state_view_v1_bcs"); },
            session: async () => { throw new Error("unused"); },
            workerEndpoint: async (addr: string) => `http://worker/${fake.workers.indexOf(AccountAddress.fromString(addr).toStringLong())}`,
            workerEncKey: async () => { throw new Error("PQ requests must not use the long-term key"); },
        }),
        createAptos: () => ({
            view: async ({ payload }: { payload: { function: string; functionArguments: string[] } }) => {
                if (payload.function.endsWith("::network::state_view_v1_bcs")) return [stateViewV1Hex()];
                if (payload.function.endsWith("::pq_share_key::get_key_bcs")) {
                    expect(payload.functionArguments[1]).toBe(EPOCH_CHANGE.toStringLong());
                    return ["0x" + fx.epoch_ek_bcs_hex];
                }
                throw new Error(`unexpected view ${payload.function}`);
            },
        }),
    };
});

const PQ = await import("../src/pq-prf-for-aptos");
const { ContractID, WorkerRequest } = await import("../src/_internal/common");

const epochKeys = xwing.keygenFromSeed(hexToBytes(fx.epoch_key_seed_hex));
const responseKeys = xwing.keygenFromSeed(hexToBytes(fx.response_key_seed_hex));
const responseDk = new pke.DecryptionKey(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305, responseKeys.decryptionKey);

function fixturePayload(): InstanceType<typeof PQ.PqPrfRequestPayload> {
    return new PQ.PqPrfRequestPayload({
        keypairId: AccountAddress.fromString("0x" + fx.payload.keypair_id_hex),
        epochChange: AccountAddress.fromString("0x" + fx.payload.epoch_change_hex),
        contractId: ContractID.newAptos({
            chainId: fx.payload.chain_id,
            moduleAddr: AccountAddress.fromString("0x" + fx.payload.module_addr_hex),
            moduleName: fx.payload.module_name,
        }),
        label: hexToBytes(fx.payload.label_hex),
        accountAddress: AccountAddress.fromString("0x" + fx.payload.account_address_hex),
        responseEncKey: pke.EncryptionKey.fromBytes(hexToBytes(fx.response_ek_bcs_hex)).unwrapOrThrow("ek"),
    });
}

function fixtureProof() {
    return new PQ.AptosAccountSignatureProof({
        userAddr: AccountAddress.fromString("0x" + fx.payload.account_address_hex),
        publicKey: new Ed25519PublicKey(new Uint8Array(32).fill(0x01)),
        signature: new Ed25519Signature(new Uint8Array(64).fill(0x02)),
        fullMessage: "APTOS\nmessage: pq-prf fixture\nnonce: 0",
    });
}

describe("PqPrf wire format vs the Rust worker (pq-prf-wire-v1.json)", () => {
    it("payload BCS, WebAuthn challenge, derivation input and both ADs", () => {
        const p = fixturePayload();
        expect(bytesToHex(p.toBytes())).toBe(fx.payload_bcs_hex);
        expect(bytesToHex(PQ.PqPrfRequestPayload.fromBytes(p.toBytes()).toBytes())).toBe(fx.payload_bcs_hex);
        expect(bytesToHex(p.toWebAuthnChallenge())).toBe(fx.webauthn_challenge_hex);
        expect(bytesToHex(p.derivationInput())).toBe(fx.derivation_input_hex);
        expect(bytesToHex(PQ.requestAd(EPOCH_CHANGE))).toBe(fx.request_ad_hex);
        expect(bytesToHex(p.responseAd())).toBe(fx.response_ad_hex);
    });

    it("WorkerRequest::PqPrf (tag 4) and the request envelope", () => {
        const proof = fixtureProof();
        expect(bytesToHex(proof.toBytes())).toBe(fx.auth_proof_bcs_hex);
        const req = WorkerRequest.newPqPrf(new PQ.PqPrfRequest({ payload: fixturePayload(), authProof: proof }));
        const reqBytes = req.toBytes();
        expect(bytesToHex(reqBytes)).toBe(fx.request_bcs_hex);
        expect(reqBytes[0]).toBe(4);

        const epochEk = pke.EncryptionKey.fromBytes(hexToBytes(fx.epoch_ek_bcs_hex)).unwrapOrThrow("epoch ek");
        expect(epochEk.toHex())
            .toBe(new pke.EncryptionKey(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305, epochKeys.encryptionKey).toHex());
        // Deterministic envelope = the Rust bytes.
        const ct = xwing.encryptDerand({
            encryptionKey: epochKeys.encryptionKey,
            plaintext: reqBytes,
            aad: PQ.requestAd(EPOCH_CHANGE),
            eseed: hexToBytes(fx.request_eseed_hex),
        });
        expect(new pke.Ciphertext(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305, ct).toHex()).toBe(fx.request_body_hex);
    });

    it("a randomized TS envelope opens with the worker's epoch key under the epoch change's AD only", async () => {
        const epochEk = pke.EncryptionKey.fromBytes(hexToBytes(fx.epoch_ek_bcs_hex)).unwrapOrThrow("epoch ek");
        const reqBytes = hexToBytes(fx.request_bcs_hex);
        const body = await PQ.encryptRequest({ workerPqKey: epochEk, epochChange: EPOCH_CHANGE, requestBytes: reqBytes });
        expect(body.slice(0, 6)).toBe("02e008");
        const ct = pke.Ciphertext.fromHex(body).unwrapOrThrow("ct");
        const epochDk = new pke.DecryptionKey(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305, epochKeys.decryptionKey);
        const pt = (await pke.decrypt({ decryptionKey: epochDk, ciphertext: ct, aad: PQ.requestAd(EPOCH_CHANGE) }))
            .unwrapOrThrow("decrypt");
        expect(bytesToHex(pt)).toBe(fx.request_bcs_hex);
        const other = AccountAddress.fromString("0x" + "06".repeat(32));
        const wrong = await pke.decrypt({ decryptionKey: epochDk, ciphertext: ct, aad: PQ.requestAd(other) });
        expect(wrong.isOk).toBe(false);
        const hpke = await pke.keygen();
        await expect(PQ.encryptRequest({ workerPqKey: hpke.encryptionKey, epochChange: EPOCH_CHANGE, requestBytes: reqBytes }))
            .rejects.toThrow(/X-Wing/);
    });

    it("opens the Rust responses, checks slots and request binding, and robust-decodes them", async () => {
        const p = fixturePayload();
        const parts = [];
        for (const r of fx.responses) {
            expect(r.body_hex.length).toBe(2 * 4184);
            const partial = await PQ.openResponse({ bodyHex: r.body_hex, payload: p, responseDecryptionKey: responseDk, slot: r.slot });
            expect(bytesToHex(pilvi.serializePartial(r.slot, partial))).toBe(r.partial_hex);
            parts.push({ slot: r.slot, partial });
        }
        await expect(PQ.openResponse({ bodyHex: fx.responses[1].body_hex, payload: p, responseDecryptionKey: responseDk, slot: 2 }))
            .rejects.toThrow(/slot/);
        const other = fixturePayload();
        other.label = new TextEncoder().encode("other");
        await expect(PQ.openResponse({ bodyHex: fx.responses[1].body_hex, payload: other, responseDecryptionKey: responseDk, slot: 1 }))
            .rejects.toThrow();
        const v = pilvi.robustDecode(parts, fx.n, fx.t, fx.f);
        expect(bytesToHex(v)).toBe(fx.prf_value_hex);
        expect(bytesToHex(pilvi.deriveOutput(v, p.derivationInput()))).toBe(fx.output_hex);
    });
});

// ── DerivationSession against fake workers ────────────────────────────────────────

const epochDk = new pke.DecryptionKey(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305, epochKeys.decryptionKey);

/** A fake worker: opens the PQ envelope, checks tag and epoch change, answers with the fixture partial. */
async function fakeWorker(slot: number, body: string): Promise<Response> {
    const behaviour = fake.behaviour.get(slot) ?? "honest";
    if (behaviour === "offline") throw new TypeError("fetch failed (worker offline)");
    const ct = pke.Ciphertext.fromHex(body).unwrapOrThrow("envelope");
    const pt = (await pke.decrypt({ decryptionKey: epochDk, ciphertext: ct, aad: PQ.requestAd(EPOCH_CHANGE) }))
        .unwrapOrThrow("worker decrypt");
    const d = new Deserializer(pt);
    expect(d.deserializeU8()).toBe(4);
    const payload = PQ.PqPrfRequestPayload.deserialize(d);
    expect(payload.epochChange.equals(EPOCH_CHANGE)).toBe(true);
    expect(bytesToHex(payload.derivationInput())).toBe(fx.derivation_input_hex);
    let partial = hexToBytes(fx.responses[slot].partial_hex);
    if (behaviour === "wrong") {
        partial = partial.slice();
        for (let k = 3; k < partial.length; k += 7) partial[k] ^= 0x5a;
    }
    if (behaviour === "wrong-slot") {
        partial = partial.slice();
        partial[2] = (slot + 1) % fx.n;
    }
    const resp = await pke.encrypt({ encryptionKey: payload.responseEncKey, plaintext: partial, aad: payload.responseAd() });
    return new Response(resp.toHex(), { status: 200 });
}

const fakeFetch: typeof globalThis.fetch = async (input, init) => {
    const slot = Number(String(input).split("/").pop());
    return fakeWorker(slot, String(init?.body));
};

async function runDerive(label: Uint8Array = hexToBytes(fx.payload.label_hex)): Promise<Uint8Array> {
    return PQ.derive({
        aceDeployment: { contractAddr: AccountAddress.fromString("0x" + "ac".repeat(32)), apiEndpoint: "http://fullnode.invalid/v1" } as any,
        keypairId: AccountAddress.fromString("0x" + fx.payload.keypair_id_hex),
        chainId: fx.payload.chain_id,
        moduleAddr: AccountAddress.fromString("0x" + fx.payload.module_addr_hex),
        moduleName: fx.payload.module_name,
        label,
        accountAddress: AccountAddress.fromString("0x" + fx.payload.account_address_hex),
        sign: async (msg) => {
            expect(msg.startsWith("0x")).toBe(true);
            return {
                pubKey: new Ed25519PublicKey(new Uint8Array(32).fill(0x01)),
                signature: new Ed25519Signature(new Uint8Array(64).fill(0x02)),
                fullMessage: `APTOS\nmessage: ${msg}\nnonce: 0`,
            };
        },
        fetch: fakeFetch,
    });
}

describe("PQPRF_Aptos.derive against fake workers (n = 4, t = 2, f = 1)", () => {
    beforeEach(() => {
        fake.workers = [1, 2, 3, 4].map((k) => AccountAddress.fromString("0x" + k.toString(16).padStart(64, "0")).toStringLong());
        fake.behaviour = new Map();
        vi.spyOn(console, "log").mockImplementation(() => {});
    });

    it("all honest: the fixture's output", async () => {
        expect(bytesToHex(await runDerive())).toBe(fx.output_hex);
    });

    it("network::state_view_v1_bcs: the StateViewV0 bytes, then the PQ epoch changes", async () => {
        const { State, StateViewV1 } = await import("../src/network");
        const bytes = hexToBytes(stateViewV1Hex().slice(2));
        const v = StateViewV1.fromBytes(bytes).unwrapOrThrow("v1");
        expect(v.state.curNodes.map((a) => a.toStringLong())).toEqual(fake.workers);
        expect(v.pqCurrentEpochChange?.equals(EPOCH_CHANGE)).toBe(true);
        expect([v.pqPreviousEpochChange, v.epochChangeRequiresPqKeys, v.epochChangeFailed]).toEqual([undefined, false, false]);
        // The v0 prefix decodes on its own; the 66 bytes after it are the PQ fields.
        expect(State.fromBytes(bytes.slice(0, bytes.length - 66)).isOk).toBe(true);
        const trailing = new Uint8Array([...bytes, 0]);
        expect(StateViewV1.fromBytes(trailing).isOk).toBe(false);
    });

    it("f = 1 wrong partial, or a wrong-slot partial, or one offline worker: still the same output", async () => {
        for (const [slot, b] of [[0, "wrong"], [3, "wrong"], [2, "wrong-slot"], [1, "offline"]] as const) {
            fake.behaviour = new Map([[slot, b]]);
            expect(bytesToHex(await runDerive()), `${b} at ${slot}`).toBe(fx.output_hex);
        }
    });

    it("more than f faulty workers: an error, never a value", async () => {
        for (const faults of [
            [[0, "wrong"], [1, "wrong"]],
            [[0, "wrong"], [2, "offline"]],
            [[1, "offline"], [3, "offline"]],
        ] as const) {
            fake.behaviour = new Map(faults.map(([s, b]) => [s, b]));
            await expect(runDerive(), JSON.stringify(faults)).rejects.toThrow(/refusing to output a value/);
        }
    });

    it("rejects a keypair that is not a PQ PRF secret", async () => {
        const session = await PQ.DerivationSession.create({
            aceDeployment: { contractAddr: AccountAddress.fromString("0x" + "ac".repeat(32)) } as any,
            keypairId: AccountAddress.fromString("0x" + "cd".repeat(32)),
            contractId: ContractID.newAptos({ chainId: 4, moduleAddr: AccountAddress.fromString("0x" + "0c".repeat(32)), moduleName: "m" }),
            label: new Uint8Array([1]),
            accountAddress: AccountAddress.fromString("0x" + "0a".repeat(32)),
            fetch: fakeFetch,
        });
        await expect(session.getRequestToSign()).rejects.toThrow(/not a secret of the current epoch/);
    });
});
