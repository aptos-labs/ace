// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/** The saved `node new` / `node edit` form, validated back into its fields. */

import { parse as parseToml } from 'smol-toml';

import type { ChainRpcOverrides } from '../config.js';
import { checkoutReleaseMajor, missingImageError } from '../node-image.js';
import type { Scheme } from './index.js';
import { CHAIN_RPC_KEYS } from './lines.js';

export interface ParsedNodeForm {
    alias?:                  string;
    image?:                  string;
    rpcApiKey?:              string;
    gasStationKey?:          string;
    chainRpc?:               ChainRpcOverrides;
    project?:                string;
    region?:                 string;
    maintainerServiceName?:  string;
    handlerServiceName?:     string;
    handlerMaxInstances?:    number;
    port?:                   string;
    peerPort?:               string;
    containerName?:          string;
    repoPath?:               string;
    logMaxMb?:               number;
    stateStore?:             string;
    s3AccessKeyId?:          string;
    s3SecretAccessKey?:      string;
    userEndpoint?:           string;
    peerEndpoint?:           string;
}

const FORBIDDEN_TOP = new Set([
    'accountAddr', 'accountSk', 'aceAddr', 'rpcUrl', 'nodeRpcUrl',
    'platform', 'mode', 'gcp', 'docker', 'local',
]);

interface SchemaField {
    required: boolean;
    type: 'string' | 'number';
    /** Why a missing or empty value is refused, if more than "required". */
    missing?: () => string;
}

const opt = { required: false, type: 'string' } as const;
const req = { required: true, type: 'string' } as const;
const reqNum = { required: true, type: 'number' } as const;
const image: SchemaField = { ...req, missing: () => missingImageError(checkoutReleaseMajor()) };
const COMMON = { alias: opt, rpcApiKey: opt, gasStationKey: opt, userEndpoint: opt, peerEndpoint: opt };

const SCHEMA: Record<Scheme, Record<string, SchemaField>> = {
    'gcp-cloudrun-microservices': {
        ...COMMON, image, project: req, region: req, maintainerServiceName: req, handlerServiceName: req,
        handlerMaxInstances: reqNum, stateStore: req, s3AccessKeyId: opt, s3SecretAccessKey: opt,
    },
    'docker-monolith': { ...COMMON, image, containerName: req, port: req, peerPort: req, stateStore: opt },
    'local-build-monolith': { ...COMMON, repoPath: req, port: req, peerPort: req, logMaxMb: reqNum, stateStore: opt },
    'metadata-management-only': { ...COMMON, stateStore: req, userEndpoint: req, peerEndpoint: req },
};

function checkKeys(scheme: Scheme, doc: Record<string, unknown>): void {
    for (const k of Object.keys(doc)) {
        if (k === 'chainRpc') continue;
        if (FORBIDDEN_TOP.has(k)) {
            throw new Error(
                `Field "${k}" is read-only — it binds this profile to a specific deployment / platform. ` +
                `Remove (or leave commented) and re-save. To change it, recreate the profile.`,
            );
        }
        if (!(k in SCHEMA[scheme])) {
            const allowed = Object.keys(SCHEMA[scheme]).concat('chainRpc').join(', ');
            throw new Error(`Unknown field "${k}" for scheme ${scheme} — typo? Allowed: ${allowed}.`);
        }
    }
}

function readField(k: string, f: SchemaField, v: unknown): string | number | undefined {
    if (f.required && f.missing && (v === undefined || v === '')) throw new Error(f.missing());
    if (v === undefined) {
        if (f.required) throw new Error(`Required field "${k}" is missing (uncomment it and set a value).`);
        return undefined;
    }
    if (f.type === 'number') {
        if (typeof v !== 'number' || !Number.isFinite(v)) throw new Error(`Field "${k}" must be a TOML integer/float (got ${typeof v}).`);
        return v;
    }
    if (typeof v !== 'string') throw new Error(`Field "${k}" must be a TOML string in quotes (got ${typeof v}).`);
    if (v === '' && f.required) throw new Error(`Required field "${k}" is empty.`);
    return v === '' ? undefined : v; // empty optional → unset (same as commented-out)
}

function readChainRpc(rpcDoc: unknown): ChainRpcOverrides | undefined {
    if (rpcDoc === undefined) return undefined;
    if (typeof rpcDoc !== 'object' || rpcDoc === null || Array.isArray(rpcDoc)) {
        throw new Error(`Field "chainRpc" must be a TOML table (use "[chainRpc]" header).`);
    }
    const chainRpc: ChainRpcOverrides = {};
    for (const [k, v] of Object.entries(rpcDoc)) {
        if (!CHAIN_RPC_KEYS.includes(k as keyof ChainRpcOverrides)) {
            throw new Error(`Unknown chainRpc key "${k}" — typo? Allowed: ${CHAIN_RPC_KEYS.join(', ')}.`);
        }
        if (typeof v !== 'string') throw new Error(`chainRpc."${k}" must be a TOML string (got ${typeof v}).`);
        if (v !== '') (chainRpc as Record<string, string>)[k] = v;
    }
    return Object.keys(chainRpc).length > 0 ? chainRpc : undefined;
}

export function parseTemplate(scheme: Scheme, content: string): ParsedNodeForm {
    let doc: Record<string, unknown>;
    try {
        doc = parseToml(content) as Record<string, unknown>;
    } catch (e) {
        throw new Error(`TOML parse error: ${(e as Error).message}`);
    }
    checkKeys(scheme, doc);
    const out: Record<string, unknown> = {};
    for (const [k, f] of Object.entries(SCHEMA[scheme])) {
        const v = readField(k, f, doc[k]);
        if (v !== undefined) out[k] = v;
    }
    const chainRpc = readChainRpc(doc.chainRpc);
    if (chainRpc) out.chainRpc = chainRpc;
    return out as ParsedNodeForm;
}
