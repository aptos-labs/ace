// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Notes encrypted with AES-256-GCM under a key derived (HKDF-SHA-256) from the user's notes
 * secret. A sealed note is `iv (12 bytes) ‖ ciphertext ‖ tag`.
 */

const { subtle } = globalThis.crypto;
const encoder = new TextEncoder();
const KEY_INFO = encoder.encode('private-notes/v1/aes-256-gcm');
const IV_LENGTH = 12;

/** A copy backed by a plain `ArrayBuffer`, as WebCrypto's types ask for. */
const own = (b: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(b);

async function noteKey(secret: Uint8Array): Promise<CryptoKey> {
    const base = await subtle.importKey('raw', own(secret), 'HKDF', false, ['deriveKey']);
    const params = { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: KEY_INFO };
    return subtle.deriveKey(params, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function sealNote(secret: Uint8Array, text: string): Promise<Uint8Array> {
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, await noteKey(secret), encoder.encode(text)));
    const sealed = new Uint8Array(IV_LENGTH + ct.length);
    sealed.set(iv);
    sealed.set(ct, IV_LENGTH);
    return sealed;
}

/** Throws if `sealed` was not sealed under `secret` or was changed. */
export async function openNote(secret: Uint8Array, sealed: Uint8Array): Promise<string> {
    const iv = own(sealed.subarray(0, IV_LENGTH));
    const pt = await subtle.decrypt({ name: 'AES-GCM', iv }, await noteKey(secret), own(sealed.subarray(IV_LENGTH)));
    return new TextDecoder().decode(pt);
}
