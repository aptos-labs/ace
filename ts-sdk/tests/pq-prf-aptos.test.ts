// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

// WorkerRequest::PqPrf client side (docs/auditor/wire-formats.md §3):
// - byte-for-byte against the Rust worker's fixture test-fixtures/pq-prf-wire-v1.json;
// - the DerivationSession flow end to end against fake chain reads and fake workers that answer
//   with the fixture's partials (honest, wrong, offline, ...) behind a hook that binds the response
//   key: it prints nothing, and when it fails its error says what each worker did.

import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { AccountAddress, Deserializer, Serializer } from "@aptos-labs/ts-sdk";
import { sha3_256 } from "@noble/hashes/sha3";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

import * as pke from "../src/pke";
import * as xwing from "../src/pke/xwing";
import * as pilvi from "../src/pilvi";

type Fixture = {
    n: number; t: number; f: number;
    epoch: number;
    epoch_change_hex: string;
    epoch_key_seed_hex: string;
    epoch_ek_bcs_hex: string;
    response_key_seed_hex: string;
    response_ek_bcs_hex: string;
    payload: {
        keypair_id_hex: string; epoch_change_hex: string; chain_id: number;
        module_addr_hex: string; module_name: string; label_hex: string; proof_hex: string;
    };
    payload_bcs_hex: string;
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
type Behaviour =
    | "honest" | "wrong" | "offline" | "wrong-slot" | "no-key"
    | "refuse-404" | "hang" | "garbage" | "wrong-key";
const fake = {
    workers: [] as string[],
    behaviour: new Map<number, Behaviour>(),
    /** Called when a "hang" worker is asked: its timeout runs from then on. */
    onHang: () => {},
};
/** The fake app's proof: `SHA3-256(BCS(label) ‖ response_enc_key)`, so it binds the response key. */
function appProof(label: Uint8Array, responseEncKey: Uint8Array): Uint8Array {
    const s = new Serializer();
    s.serializeBytes(label);
    s.serializeFixedBytes(responseEncKey);
    return sha3_256(s.toUint8Array());
}
const CORE = AccountAddress.fromString("0x" + "ac".repeat(32));
const VERSION = AccountAddress.fromString("0x" + "0b".repeat(32));

/** BCS of `network_view::StateView` for the fake chain: version `VERSION` (running), committee
 *  `fake.workers` at `http://worker/<slot>` with the fixture's epoch key (none for "no-key"),
 *  the fixture's PQ secret, current epoch change `EPOCH_CHANGE`, no proposal, no running epoch
 *  change. */
function stateViewHex(): string {
    const s = new Serializer();
    VERSION.serialize(s);
    AccountAddress.ZERO.serialize(s); // successor: none
    s.serializeU64(3); // epoch
    s.serializeU64(0); // epoch_start_time_micros
    s.serializeU64(60_000_000); // epoch_duration_micros
    s.serializeU32AsUleb128(fake.workers.length);
    fake.workers.forEach((w, slot) => {
        AccountAddress.fromString(w).serialize(s);
        s.serializeU8(1);
        s.serializeStr(`http://worker/${slot}`);
        if (fake.behaviour.get(slot) === "no-key") {
            s.serializeU8(0);
        } else {
            s.serializeU8(1);
            s.serializeFixedBytes(hexToBytes(fx.epoch_ek_bcs_hex));
        }
    });
    s.serializeU32AsUleb128(1); // secrets
    const kid = AccountAddress.fromString("0x" + fx.payload.keypair_id_hex);
    kid.serialize(s); // keypair_id
    kid.serialize(s); // session
    s.serializeU64(16); // expected_usage
    s.serializeStr("pq");
    EPOCH_CHANGE.serialize(s); // epoch_change
    AccountAddress.ZERO.serialize(s); // previous_epoch_change
    s.serializeU32AsUleb128(fake.workers.length);
    fake.workers.forEach(() => s.serializeU8(0)); // proposals: none
    s.serializeU8(0); // epoch_change_info: none
    return "0x" + bytesToHex(s.toUint8Array());
}

vi.mock("../src/_internal/common", async (importOriginal) => {
    const mod = await importOriginal<typeof import("../src/_internal/common")>();
    return {
        ...mod,
        getChainReader: () => { throw new Error("PQ requests read everything from the version's state view"); },
        createAptos: () => ({
            view: async ({ payload }: { payload: { function: string; functionArguments: string[] } }) => {
                if (payload.function === `${CORE.toStringLong()}::core::current`) return [VERSION.toStringLong()];
                if (payload.function === `${VERSION.toStringLong()}::network::state_view_bcs`) return [stateViewHex()];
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
        responseEncKey: pke.EncryptionKey.fromBytes(hexToBytes(fx.response_ek_bcs_hex)).unwrapOrThrow("ek"),
        proof: hexToBytes(fx.payload.proof_hex),
    });
}

describe("PqPrf wire format vs the Rust worker (pq-prf-wire-v1.json)", () => {
    it("payload BCS, derivation input and both ADs", () => {
        const p = fixturePayload();
        expect(bytesToHex(p.toBytes())).toBe(fx.payload_bcs_hex);
        expect(bytesToHex(PQ.PqPrfRequestPayload.fromBytes(p.toBytes()).toBytes())).toBe(fx.payload_bcs_hex);
        expect(bytesToHex(p.derivationInput())).toBe(fx.derivation_input_hex);
        expect(new TextDecoder().decode(p.derivationInput().slice(1, 19))).toBe(PQ.DERIVATION_INPUT_DST);
        expect(bytesToHex(PQ.requestAd(EPOCH_CHANGE))).toBe(fx.request_ad_hex);
        expect(bytesToHex(p.responseAd())).toBe(fx.response_ad_hex);
    });

    it("WorkerRequest::PqPrf (tag 4) and the request envelope", () => {
        const reqBytes = WorkerRequest.newPqPrf(fixturePayload()).toBytes();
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
        const epochPrefix = new Serializer();
        epochPrefix.serializeU64(fx.epoch);
        expect(bytesToHex(epochPrefix.toUint8Array()) + new pke.Ciphertext(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305, ct).toHex())
            .toBe(fx.request_body_hex);
    });

    it("a randomized TS envelope opens with the worker's epoch key under the epoch change's AD only", async () => {
        const epochEk = pke.EncryptionKey.fromBytes(hexToBytes(fx.epoch_ek_bcs_hex)).unwrapOrThrow("epoch ek");
        const reqBytes = hexToBytes(fx.request_bcs_hex);
        const body = await PQ.encryptRequest({ workerPqKey: epochEk, epoch: fx.epoch, epochChange: EPOCH_CHANGE, requestBytes: reqBytes });
        expect(body.slice(0, 16)).toBe("0300000000000000"); // the epoch, u64 little endian
        expect(body.slice(16, 22)).toBe("02e008");
        const ct = pke.Ciphertext.fromHex(body.slice(16)).unwrapOrThrow("ct");
        const epochDk = new pke.DecryptionKey(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305, epochKeys.decryptionKey);
        const pt = (await pke.decrypt({ decryptionKey: epochDk, ciphertext: ct, aad: PQ.requestAd(EPOCH_CHANGE) }))
            .unwrapOrThrow("decrypt");
        expect(bytesToHex(pt)).toBe(fx.request_bcs_hex);
        const other = AccountAddress.fromString("0x" + "06".repeat(32));
        const wrong = await pke.decrypt({ decryptionKey: epochDk, ciphertext: ct, aad: PQ.requestAd(other) });
        expect(wrong.isOk).toBe(false);
        const hpke = await pke.keygen();
        await expect(PQ.encryptRequest({ workerPqKey: hpke.encryptionKey, epoch: fx.epoch, epochChange: EPOCH_CHANGE, requestBytes: reqBytes }))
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

const epochDk = new pke.DecryptionKey(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305, epochKeys.decryptionKey);

/** A fake worker: opens the PQ envelope, checks tag and epoch change, asks the fake app's hook
 *  (403 unless the proof binds the label and response key), answers with the fixture partial. */
async function fakeWorker(slot: number, body: string): Promise<Response> {
    const behaviour = fake.behaviour.get(slot) ?? "honest";
    if (behaviour === "offline") {
        const cause = Object.assign(new Error(`connect ECONNREFUSED 10.0.0.${slot}:19000`), { code: "ECONNREFUSED" });
        throw new TypeError("fetch failed", { cause });
    }
    if (behaviour === "refuse-404") {
        return new Response("this node holds no share\n of this secret ", { status: 404, statusText: "Not Found" });
    }
    if (behaviour === "garbage") return new Response("not hex", { status: 200 });
    expect(body.slice(0, 16)).toBe("0300000000000000"); // the epoch the fake chain is at
    const ct = pke.Ciphertext.fromHex(body.slice(16)).unwrapOrThrow("envelope");
    const pt = (await pke.decrypt({ decryptionKey: epochDk, ciphertext: ct, aad: PQ.requestAd(EPOCH_CHANGE) }))
        .unwrapOrThrow("worker decrypt");
    const d = new Deserializer(pt);
    expect(d.deserializeU8()).toBe(4);
    const payload = PQ.PqPrfRequestPayload.deserialize(d);
    expect(payload.epochChange.equals(EPOCH_CHANGE)).toBe(true);
    expect(bytesToHex(payload.derivationInput())).toBe(fx.derivation_input_hex);
    if (bytesToHex(payload.proof) !== bytesToHex(appProof(payload.label, payload.responseEncKey.toBytes()))) {
        return new Response("", { status: 403 });
    }
    let partial = hexToBytes(fx.responses[slot].partial_hex);
    if (behaviour === "wrong") {
        partial = partial.slice();
        for (let k = 3; k < partial.length; k += 7) partial[k] ^= 0x5a;
    }
    if (behaviour === "wrong-slot") {
        partial = partial.slice();
        partial[2] = (slot + 1) % fx.n;
    }
    const responseEk = behaviour === "wrong-key"
        ? (await pke.keygen(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305)).encryptionKey
        : payload.responseEncKey;
    const resp = await pke.encrypt({ encryptionKey: responseEk, plaintext: partial, aad: payload.responseAd() });
    return new Response(resp.toHex(), { status: 200 });
}

/** A worker that never answers: the request fails only when the client aborts it. */
function hang(signal: AbortSignal | null | undefined): Promise<Response> {
    fake.onHang();
    return new Promise((_, reject) => {
        signal?.addEventListener("abort", () => reject(new DOMException("This operation was aborted", "AbortError")));
    });
}

const fakeFetch: typeof globalThis.fetch = async (input, init) => {
    const slot = Number(String(input).split("/").pop());
    if (fake.behaviour.get(slot) === "hang") return hang(init?.signal);
    return fakeWorker(slot, String(init?.body));
};

type Prove = (responseEncKey: Uint8Array) => Uint8Array;
const honestProve: Prove = (ek) => appProof(hexToBytes(fx.payload.label_hex), ek);

async function runDerive(prove: Prove = honestProve): Promise<Uint8Array> {
    return PQ.derive({
        aceDeployment: { contractAddr: CORE, apiEndpoint: "http://fullnode.invalid/v1" } as any,
        keypairId: AccountAddress.fromString("0x" + fx.payload.keypair_id_hex),
        chainId: fx.payload.chain_id,
        moduleAddr: AccountAddress.fromString("0x" + fx.payload.module_addr_hex),
        moduleName: fx.payload.module_name,
        label: hexToBytes(fx.payload.label_hex),
        prove,
        fetch: fakeFetch,
    });
}

/** `derive`'s error: why (first line), then one line per worker: `  <address> (<endpoint>): <what it did>`. */
async function failure(derivation: Promise<Uint8Array>): Promise<{ why: string; lines: string[] }> {
    const error = await derivation.then(() => undefined, (e: unknown) => e);
    expect(error).toBeInstanceOf(Error);
    const [head, ...lines] = (error as Error).message.split("\n");
    const why = head.match(/^ACE\.PQPRF_Aptos\.DerivationSession\.derive: (.*); refusing to output a value$/)?.[1];
    expect(why, head).toBeDefined();
    return { why: why!, lines };
}

describe("PQPRF_Aptos.derive against fake workers (n = 4, t = 2, f = 1)", () => {
    let printed: MockInstance[] = [];

    beforeEach(() => {
        fake.workers = [1, 2, 3, 4].map((k) => AccountAddress.fromString("0x" + k.toString(16).padStart(64, "0")).toStringLong());
        fake.behaviour = new Map();
        printed = (["log", "info", "warn", "error", "debug"] as const).map((level) => vi.spyOn(console, level));
    });

    afterEach(() => {
        for (const spy of printed) expect(spy, "derive printed to the console").not.toHaveBeenCalled();
        vi.restoreAllMocks();
        vi.useRealTimers();
    });

    it("all honest: the fixture's output", async () => {
        expect(bytesToHex(await runDerive())).toBe(fx.output_hex);
    });

    it("f = 1 wrong partial, or a wrong-slot partial, or one offline worker: still the same output", async () => {
        for (const [slot, b] of [[0, "wrong"], [3, "wrong"], [2, "wrong-slot"], [1, "offline"], [2, "no-key"]] as const) {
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

    it("the hook gets the session's response key: a proof over another key is refused by every worker", async () => {
        const other = (await pke.keygen(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305)).encryptionKey.toBytes();
        let given: Uint8Array | undefined;
        expect(bytesToHex(await runDerive((ek) => { given = ek; return honestProve(ek); }))).toBe(fx.output_hex);
        expect(given!.length).toBe(1219);
        expect(bytesToHex(given!.slice(0, 3))).toBe("02c009");
        const { lines } = await failure(runDerive(() => honestProve(other)));
        expect(lines).toEqual(fake.workers.map((w, slot) => `  ${w} (http://worker/${slot}): HTTP 403`));
    });

    it("the error says what each worker did: HTTP status and reason, network error, timeout", async () => {
        vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
        fake.behaviour = new Map<number, Behaviour>([[0, "refuse-404"], [1, "offline"], [2, "hang"]]);
        const asked = new Promise<void>((resolve) => { fake.onHang = resolve; });
        const failed = failure(runDerive());
        await asked;
        await vi.advanceTimersByTimeAsync(8000);
        const { why, lines } = await failed;
        expect(why).toBe("only 1 valid response, need 3 (n=4, t=2, f=1)");
        const [w0, w1, w2, w3] = fake.workers;
        expect(lines).toEqual([
            `  ${w0} (http://worker/0): HTTP 404 Not Found: this node holds no share of this secret`,
            `  ${w1} (http://worker/1): network error: fetch failed (connect ECONNREFUSED 10.0.0.1:19000)`,
            `  ${w2} (http://worker/2): no response within 8 s`,
            `  ${w3} (http://worker/3): partial received`,
        ]);
    });

    it("the error says what each worker did: unusable responses, no epoch key", async () => {
        fake.behaviour = new Map<number, Behaviour>([[0, "garbage"], [1, "wrong-key"], [2, "wrong-slot"], [3, "no-key"]]);
        const [w0, w1, w2, w3] = fake.workers;
        expect((await failure(runDerive())).lines).toEqual([
            `  ${w0} (http://worker/0): response is not a ciphertext`,
            `  ${w1} (http://worker/1): response does not decrypt for this request`,
            `  ${w2} (http://worker/2): partial slot 3 != committee index 2`,
            `  ${w3} (http://worker/3): not registered with the current epoch change`,
        ]);
    });

    it("getResponseEncKey is the BCS of the session's X-Wing key", async () => {
        const session = await PQ.DerivationSession.create({
            aceDeployment: { contractAddr: CORE } as any,
            keypairId: AccountAddress.fromString("0x" + fx.payload.keypair_id_hex),
            contractId: ContractID.newAptos({ chainId: 4, moduleAddr: AccountAddress.fromString("0x" + "0c".repeat(32)), moduleName: "m" }),
            label: new Uint8Array([1]),
        });
        const ek = session.getResponseEncKey();
        expect(bytesToHex(ek)).toBe(session.responseEncryptionKey.toHex());
        expect(pke.EncryptionKey.fromBytes(ek).unwrapOrThrow("ek").scheme).toBe(pke.SCHEME_XWING_HKDF_SHA256_CHACHA20POLY1305);
    });

    it("rejects a keypair that is not a PQ PRF secret", async () => {
        const session = await PQ.DerivationSession.create({
            aceDeployment: { contractAddr: CORE } as any,
            keypairId: AccountAddress.fromString("0x" + "cd".repeat(32)),
            contractId: ContractID.newAptos({ chainId: 4, moduleAddr: AccountAddress.fromString("0x" + "0c".repeat(32)), moduleName: "m" }),
            label: new Uint8Array([1]),
            fetch: fakeFetch,
        });
        await expect(session.derive(new Uint8Array())).rejects.toThrow(/not a secret of the current epoch/);
    });
});
