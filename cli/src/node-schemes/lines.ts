// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** TOML lines of the `node new` / `node edit` forms, each with its comment block. */

import { CLI } from '../cli-name.js';
import type { ChainRpcOverrides } from '../config.js';

export const CHAIN_RPC_PLACEHOLDERS: Record<keyof ChainRpcOverrides, string> = {
    aptosMainnetApi:      'https://api.mainnet.aptoslabs.com/v1',
    aptosMainnetApikey:   'AG-yourkey...',
    aptosTestnetApi:      'https://api.testnet.aptoslabs.com/v1',
    aptosTestnetApikey:   'AG-yourkey...',
    aptosLocalnetApi:     'http://127.0.0.1:8080/v1',
    aptosLocalnetApikey:  'AG-yourkey...',
    aptosShelbynetApi:    'https://api.shelbynet.shelby.xyz/v1',
    aptosShelbynetApikey: 'AG-yourkey...',
    aptosShelbyPrivateBetaApi:    'https://<your-shelby-private-beta-fullnode>/v1',
    aptosShelbyPrivateBetaApikey: 'AG-yourkey...',
};

export const CHAIN_RPC_KEYS = Object.keys(CHAIN_RPC_PLACEHOLDERS) as (keyof ChainRpcOverrides)[];
const COMMENT_WIDTH = 88;

export function commentBlock(comments: string | string[]): string {
    const lines = Array.isArray(comments) ? comments : [comments];
    return lines.flatMap(wrapComment).join('\n');
}

function wrapComment(text: string): string[] {
    if (text === '') return ['#'];
    const lines: string[] = [];
    let line = '#';
    for (const word of text.split(/\s+/)) {
        const next = line === '#' ? `# ${word}` : `${line} ${word}`;
        if (next.length <= COMMENT_WIDTH || line === '#') {
            line = next;
            continue;
        }
        lines.push(line);
        line = `# ${word}`;
    }
    lines.push(line);
    return lines;
}

export function renderChainRpcBlock(existing?: ChainRpcOverrides, applicabilityNote = ''): string {
    const lines = [
        commentBlock([
            'Per-chain RPC overrides.',
            'Commented out by default; uncomment to override worker defaults.',
            ...(applicabilityNote ? [applicabilityNote] : []),
            'Aptos API keys: https://developers.aptoslabs.com/.',
        ]),
        '[chainRpc]',
    ];
    for (const k of CHAIN_RPC_KEYS) {
        const set = existing?.[k];
        lines.push(set ? `${k.padEnd(20)} = "${set}"` : `# ${k.padEnd(20)} = "${CHAIN_RPC_PLACEHOLDERS[k]}"`);
    }
    return lines.join('\n');
}

/** Uncommented when a value exists, commented out (with the placeholder as a hint) otherwise. */
export function nullableLine(key: string, value: string | undefined, placeholder: string, comments: string | string[]): string {
    const field = `${key.padEnd(20)} = "${value ?? placeholder}"`;
    const prefix = value !== undefined && value !== '' ? '' : '# ';
    return `${commentBlock(comments)}\n${prefix}${field}`;
}

export function stringLine(key: string, value: string, comments: string | string[]): string {
    return `${commentBlock(comments)}\n${key.padEnd(20)} = "${value}"`;
}

export function numberLine(key: string, value: number, comments: string | string[]): string {
    return `${commentBlock(comments)}\n${key.padEnd(20)} = ${value}`;
}

export function commentedStringLine(key: string, value: string, comments: string | string[]): string {
    return `${commentBlock(comments)}\n# ${key.padEnd(20)} = "${value}"`;
}

export const HEADER_READONLY_NOTE = `#   * Required fields are uncommented; edit to taste.
#   * Optional fields are commented out — uncomment + set a literal value.
#     A commented-out optional field means "unset" (use the default).
#   * Identity / from-blob fields are shown commented for reference only;
#     uncommenting any of them will be rejected when you save.`;

export function aliasLine(existing?: string): string {
    return nullableLine('alias', existing, 'my-testnet-node', [
        'Optional display name for this node profile.',
        `Shown by \`${CLI} node ls\` and status commands.`,
    ]);
}
