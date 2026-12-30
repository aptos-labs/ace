// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * PKE scheme 2: X-Wing hybrid KEM + HKDF-SHA256 + ChaCha20-Poly1305 (KEM-DEM).
 *
 *   KEM:  X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 + X25519, SHA3-256 combiner
 *         with label `\./` `/^\`. Implemented by `@noble/post-quantum` (`ml_kem768_x25519`).
 *   KDF:  HKDF-SHA256(salt = empty, ikm = X-Wing shared secret, info = KDF_INFO, L = 44)
 *         -> 32-byte AEAD key || 12-byte AEAD nonce.
 *   AEAD: ChaCha20-Poly1305 (RFC 8439), caller-supplied associated data.
 *
 * Wire-compatible with `worker-components/vss-common/src/pke_xwing.rs` and
 * `contracts/pke/sources/pke_xwing.move`.
 *
 * BCS wire format (no leading scheme byte; the abstract `pke` outer enum prepends it):
 *   EncryptionKey = [ULEB128(1216)] [1216B pk = pk_M(1184) || pk_X(32)]
 *   DecryptionKey = [ULEB128(32)]   [32B X-Wing seed sk]
 *   Ciphertext    = [ULEB128(1120)] [1120B kem_ct = ct_M(1088) || ct_X(32)]
 *                   [ULEB128(len)]  [len B aead_ct incl. 16B Poly1305 tag]
 *
 * `encryptDerand` takes the 64-byte X-Wing `eseed` (32B ML-KEM coins || 32B X25519 ephemeral
 * secret). The AEAD key/nonce depend only on (pk, eseed): never reuse an eseed for a
 * different plaintext or AD under the same pk.
 */
import { Deserializer, Serializer } from "@aptos-labs/ts-sdk";
import { bytesToHex, hexToBytes, randomBytes } from "@noble/hashes/utils";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { chacha20poly1305 } from "@noble/ciphers/chacha";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { Result } from "../result";

export const ENCAPSULATION_KEY_BYTES = 1216;
export const DECAPSULATION_KEY_BYTES = 32;
export const KEM_CIPHERTEXT_BYTES = 1120;
export const ENCAPS_SEED_BYTES = 64;
export const AEAD_TAG_BYTES = 16;
export const KDF_INFO = new TextEncoder().encode("ACE/PKE/XWING-HKDF-SHA256-CHACHA20POLY1305/v1");

const MLKEM768_PK_BYTES = 1184;
const AEAD_KEY_BYTES = 32;
const AEAD_NONCE_BYTES = 12;

const XWing = ml_kem768_x25519;

function assertConsumed(d: Deserializer, label: string): void {
    if (d.remaining() !== 0) throw new Error(`${label}: trailing bytes`);
}

function hexStringToBytes(hex: string): Uint8Array {
    const h = hex.trim();
    return hexToBytes(h.startsWith("0x") || h.startsWith("0X") ? h.slice(2) : h);
}

/** FIPS 203 §7.2 encapsulation-key check: every 12-bit coefficient of the ML-KEM-768
 *  public key (first 1152 bytes; the last 32 are rho) must be < q = 3329. */
function mlkemEncapsulationKeyIsValid(pkM: Uint8Array): boolean {
    const Q = 3329;
    const polyBytes = 1152;
    for (let i = 0; i < polyBytes; i += 3) {
        const b0 = pkM[i], b1 = pkM[i + 1], b2 = pkM[i + 2];
        const c0 = b0 | ((b1 & 0x0f) << 8);
        const c1 = (b1 >> 4) | (b2 << 4);
        if (c0 >= Q || c1 >= Q) return false;
    }
    return true;
}

export class EncryptionKey {
    pk: Uint8Array; // 1216B X-Wing encapsulation key

    constructor(pk: Uint8Array) {
        if (pk.length !== ENCAPSULATION_KEY_BYTES) {
            throw new Error(`EncryptionKey: pk must be ${ENCAPSULATION_KEY_BYTES} bytes, got ${pk.length}`);
        }
        if (!mlkemEncapsulationKeyIsValid(pk.subarray(0, MLKEM768_PK_BYTES))) {
            throw new Error("EncryptionKey: invalid ML-KEM-768 encapsulation key (coefficient >= q)");
        }
        this.pk = pk;
    }

    static deserialize(d: Deserializer): Result<EncryptionKey> {
        return Result.capture({
            recordsExecutionTimeMs: false,
            task: () => new EncryptionKey(d.deserializeBytes()),
        });
    }

    serialize(s: Serializer): void {
        s.serializeBytes(this.pk);
    }

    toBytes(): Uint8Array {
        const s = new Serializer();
        this.serialize(s);
        return s.toUint8Array();
    }

    static fromBytes(bytes: Uint8Array): Result<EncryptionKey> {
        return Result.capture({
            recordsExecutionTimeMs: false,
            task: () => {
                const d = new Deserializer(bytes);
                const ek = EncryptionKey.deserialize(d).unwrapOrThrow("EncryptionKey.fromBytes");
                assertConsumed(d, "EncryptionKey.fromBytes");
                return ek;
            },
        });
    }

    toHex(): string { return bytesToHex(this.toBytes()); }

    static fromHex(hex: string): Result<EncryptionKey> {
        return Result.capture({
            recordsExecutionTimeMs: false,
            task: () => EncryptionKey.fromBytes(hexStringToBytes(hex))
                            .unwrapOrThrow("EncryptionKey.fromHex"),
        });
    }
}

export class DecryptionKey {
    sk: Uint8Array; // 32B X-Wing decapsulation key (seed)

    constructor(sk: Uint8Array) {
        if (sk.length !== DECAPSULATION_KEY_BYTES) {
            throw new Error(`DecryptionKey: sk must be ${DECAPSULATION_KEY_BYTES} bytes, got ${sk.length}`);
        }
        this.sk = sk;
    }

    static deserialize(d: Deserializer): Result<DecryptionKey> {
        return Result.capture({
            recordsExecutionTimeMs: false,
            task: () => new DecryptionKey(d.deserializeBytes()),
        });
    }

    serialize(s: Serializer): void {
        s.serializeBytes(this.sk);
    }

    toBytes(): Uint8Array {
        const s = new Serializer();
        this.serialize(s);
        return s.toUint8Array();
    }

    static fromBytes(bytes: Uint8Array): Result<DecryptionKey> {
        return Result.capture({
            recordsExecutionTimeMs: false,
            task: () => {
                const d = new Deserializer(bytes);
                const dk = DecryptionKey.deserialize(d).unwrapOrThrow("DecryptionKey.fromBytes");
                assertConsumed(d, "DecryptionKey.fromBytes");
                return dk;
            },
        });
    }

    toHex(): string { return bytesToHex(this.toBytes()); }

    static fromHex(hex: string): Result<DecryptionKey> {
        return Result.capture({
            recordsExecutionTimeMs: false,
            task: () => DecryptionKey.fromBytes(hexStringToBytes(hex))
                            .unwrapOrThrow("DecryptionKey.fromHex"),
        });
    }
}

export class Ciphertext {
    kemCt: Uint8Array;  // 1120B X-Wing ciphertext
    aeadCt: Uint8Array; // ChaCha20-Poly1305 ciphertext incl. 16B tag

    constructor(kemCt: Uint8Array, aeadCt: Uint8Array) {
        if (kemCt.length !== KEM_CIPHERTEXT_BYTES) {
            throw new Error(`Ciphertext: kemCt must be ${KEM_CIPHERTEXT_BYTES} bytes, got ${kemCt.length}`);
        }
        if (aeadCt.length < AEAD_TAG_BYTES) {
            throw new Error(`Ciphertext: aeadCt must be >= ${AEAD_TAG_BYTES} bytes (Poly1305 tag), got ${aeadCt.length}`);
        }
        this.kemCt = kemCt;
        this.aeadCt = aeadCt;
    }

    static deserialize(d: Deserializer): Result<Ciphertext> {
        return Result.capture({
            recordsExecutionTimeMs: false,
            task: () => new Ciphertext(d.deserializeBytes(), d.deserializeBytes()),
        });
    }

    serialize(s: Serializer): void {
        s.serializeBytes(this.kemCt);
        s.serializeBytes(this.aeadCt);
    }

    toBytes(): Uint8Array {
        const s = new Serializer();
        this.serialize(s);
        return s.toUint8Array();
    }

    static fromBytes(bytes: Uint8Array): Result<Ciphertext> {
        return Result.capture({
            recordsExecutionTimeMs: false,
            task: () => {
                const d = new Deserializer(bytes);
                const ct = Ciphertext.deserialize(d).unwrapOrThrow("Ciphertext.fromBytes");
                assertConsumed(d, "Ciphertext.fromBytes");
                return ct;
            },
        });
    }

    toHex(): string { return bytesToHex(this.toBytes()); }

    static fromHex(hex: string): Result<Ciphertext> {
        return Result.capture({
            recordsExecutionTimeMs: false,
            task: () => Ciphertext.fromBytes(hexStringToBytes(hex))
                            .unwrapOrThrow("Ciphertext.fromHex"),
        });
    }
}

// ── KEM layer (draft API) ────────────────────────────────────────────────────

/** X-Wing `GenerateKeyPairDerand(sk)`: the 32-byte seed is the decapsulation key.
 *  ACE derives the seed as `KDF(epoch_seed, label)`. */
export function keygenFromSeed(seed: Uint8Array): { encryptionKey: EncryptionKey; decryptionKey: DecryptionKey } {
    const decryptionKey = new DecryptionKey(Uint8Array.from(seed));
    return { encryptionKey: deriveEncryptionKey(decryptionKey), decryptionKey };
}

/** X-Wing `GenerateKeyPair()`. Sync; returned as a Promise for uniformity with HPKE. */
export async function keygen(): Promise<{ encryptionKey: EncryptionKey; decryptionKey: DecryptionKey }> {
    return keygenFromSeed(randomBytes(DECAPSULATION_KEY_BYTES));
}

export function deriveEncryptionKey(dk: DecryptionKey): EncryptionKey {
    return new EncryptionKey(XWing.getPublicKey(dk.sk));
}

/** X-Wing `EncapsulateDerand(pk, eseed)`. */
export function encapsulateDerand(ek: EncryptionKey, eseed: Uint8Array): { kemCt: Uint8Array; sharedSecret: Uint8Array } {
    if (eseed.length !== ENCAPS_SEED_BYTES) {
        throw new Error(`encapsulateDerand: eseed must be ${ENCAPS_SEED_BYTES} bytes, got ${eseed.length}`);
    }
    const { cipherText, sharedSecret } = XWing.encapsulate(ek.pk, Uint8Array.from(eseed));
    return { kemCt: cipherText, sharedSecret };
}

/** X-Wing `Decapsulate(ct, sk)`. */
export function decapsulate(dk: DecryptionKey, kemCt: Uint8Array): Uint8Array {
    if (kemCt.length !== KEM_CIPHERTEXT_BYTES) {
        throw new Error(`decapsulate: kemCt must be ${KEM_CIPHERTEXT_BYTES} bytes, got ${kemCt.length}`);
    }
    return XWing.decapsulate(kemCt, dk.sk);
}

// ── PKE layer (KEM-DEM) ──────────────────────────────────────────────────────

function aeadFor(sharedSecret: Uint8Array, ad: Uint8Array) {
    const okm = hkdf(sha256, sharedSecret, undefined, KDF_INFO, AEAD_KEY_BYTES + AEAD_NONCE_BYTES);
    return chacha20poly1305(okm.subarray(0, AEAD_KEY_BYTES), okm.subarray(AEAD_KEY_BYTES), ad);
}

/** Deterministic encryption with caller-supplied 64-byte X-Wing eseed. */
export function encryptDerand({
    encryptionKey,
    plaintext,
    aad = new Uint8Array(0),
    eseed,
}: {
    encryptionKey: EncryptionKey;
    plaintext: Uint8Array;
    aad?: Uint8Array;
    eseed: Uint8Array;
}): Ciphertext {
    const { kemCt, sharedSecret } = encapsulateDerand(encryptionKey, eseed);
    const aeadCt = aeadFor(sharedSecret, aad).encrypt(plaintext);
    return new Ciphertext(kemCt, aeadCt);
}

/** Randomized encryption. Sync; returned as a Promise for uniformity with HPKE. */
export async function encrypt({
    encryptionKey,
    plaintext,
    aad,
}: {
    encryptionKey: EncryptionKey;
    plaintext: Uint8Array;
    aad?: Uint8Array;
}): Promise<Ciphertext> {
    return encryptDerand({ encryptionKey, plaintext, aad, eseed: randomBytes(ENCAPS_SEED_BYTES) });
}

export function decryptSync(dk: DecryptionKey, ciphertext: Ciphertext, aad: Uint8Array = new Uint8Array(0)): Result<Uint8Array> {
    return Result.capture({
        recordsExecutionTimeMs: false,
        task: () => {
            const ss = decapsulate(dk, ciphertext.kemCt);
            return aeadFor(ss, aad).decrypt(ciphertext.aeadCt);
        },
    });
}

export async function decrypt(dk: DecryptionKey, ciphertext: Ciphertext, aad?: Uint8Array): Promise<Result<Uint8Array>> {
    return decryptSync(dk, ciphertext, aad);
}

