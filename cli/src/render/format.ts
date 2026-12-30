// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import type { networkView } from '@aptos-labs/ace-sdk';

import type { TrackedNode } from '../config.js';

/** ANSI styles: reset, dim, bold, green, red, cyan, yellow. */
export const R = '\x1b[0m', D = '\x1b[2m', B = '\x1b[1m';
export const G = '\x1b[32m', E = '\x1b[31m', C = '\x1b[36m', Y = '\x1b[33m';

export function shortAddr(addr: string): string {
    return `${addr.slice(0, 10)}...${addr.slice(-6)}`;
}

export function fmtSecs(s: number): string {
    if (s < 60) return `${s}s`;
    if (s < 3600) { const m = Math.floor(s / 60), rs = s % 60; return rs ? `${m}m ${rs}s` : `${m}m`; }
    if (s < 86400) { const h = Math.floor(s / 3600), rm = Math.floor((s % 3600) / 60); return rm ? `${h}h ${rm}m` : `${h}h`; }
    const d = Math.floor(s / 86400), rh = Math.floor((s % 86400) / 3600);
    return rh ? `${d}d ${rh}h` : `${d}d`;
}

export function epochTimer(view: networkView.StateView): string {
    if (view.isEpochChanging()) return `${Y}⚠ epoch change in progress${R}`;
    const elapsedMs = Date.now() - Number(view.epochStartTimeMicros / 1000n);
    const remainingMs = Number(view.epochDurationMicros / 1000n) - elapsedMs;
    if (remainingMs <= 0) return `${Y}epoch expired (a resharing starts on the next touch)${R}`;
    return `${fmtSecs(Math.ceil(remainingMs / 1000))} remaining`;
}

/** Labels addresses with the alias of a node profile of the same deployment. */
export type AddrLabeler = (addr: string) => string;

export function profileLabeler(profiles: Record<string, TrackedNode>, rpcUrl: string, core: string): AddrLabeler {
    return (addr) => {
        const match = Object.values(profiles).find(n => n.accountAddr === addr && n.rpcUrl === rpcUrl && n.aceAddr === core);
        return match?.alias ? `${addr}  ${D}(${match.alias})${R}` : addr;
    };
}

export const plainLabeler: AddrLabeler = (addr) => addr;
