// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { AccountAddress } from '@aptos-labs/ts-sdk';
import type { networkView } from '@aptos-labs/ace-sdk';

import { CLI } from '../cli-name.js';
import { deriveRpcLabel, type TrackedNode } from '../config.js';
import type { DiffRow } from '../deployment-check.js';
import { isLocalNodeAlive } from '../local-process.js';
import { redactStoreUrl, storeBackend } from '../node-runtime/state-store.js';
import { B, C, D, E, G, R, Y, epochTimer, shortAddr } from './format.js';

const MASK = '••••••••';

export function deployLabel(node: TrackedNode): string {
    if (node.mode === 'metadata-management-only') return 'external runtime (metadata management only)';
    if (node.platform === 'gcp') {
        return `GCP Cloud Run microservices (handler=${node.gcp?.handlerServiceName ?? '?'}, maintainer=${node.gcp?.maintainerServiceName ?? '?'})`;
    }
    if (node.platform === 'docker') return `Docker (${node.docker?.containerName ?? '?'})`;
    return 'local build';
}

function diffSection(heading: string | undefined, rows: DiffRow[]): string[] {
    if (rows.length === 0) return [];
    const FW = 12, VW = 36;
    const tr = (s: string) => (s.length > VW ? s.slice(0, VW - 3) + '...' : s.padEnd(VW));
    const lines = ['', ...(heading ? [`  ${B}${heading}${R}`] : [])];
    lines.push(`  ${D}${'Field'.padEnd(FW)}  ${'Profile'.padEnd(VW)}  Running${R}`, '  ' + '─'.repeat(FW + VW * 2 + 6));
    for (const row of rows) {
        const line = `  ${row.field.padEnd(FW)}  ${tr(row.secret ? MASK : row.profile)}  ${tr(row.secret ? MASK : row.running)}`;
        lines.push(row.match ? `${D}${line}${R}` : `${E}${line}  ✗${R}`);
    }
    return lines;
}

const row = (label: string, value: string) => `  ${label.padEnd(14)}: ${value}`;

function credentials(nodeKey: string, node: TrackedNode, reveal: boolean): string[] {
    const secret = (v: string | undefined) => (v ? (reveal ? v : MASK) : `${D}(not set)${R}`);
    return [
        `${B}Node: ${node.alias ?? shortAddr(node.accountAddr)}${R}  ${D}(${nodeKey})${R}`, '',
        row('account addr', node.accountAddr),
        row('account sk', secret(node.accountSk)), '',
        row('core', node.aceAddr),
        row('RPC URL', node.rpcUrl),
        row('API key', secret(node.rpcApiKey)),
        row('gas key', secret(node.gasStationKey)),
        ...(node.stateStoreS3 ? [row('S3 key', `${node.stateStoreS3.accessKeyId}  secret ${secret(node.stateStoreS3.secretAccessKey)}`)] : []),
        ...(reveal ? [] : [`  ${D}(use --reveal to show secrets)${R}`]), '',
    ];
}

/** One endpoint: the profile's, and what the node registered in the core. */
function endpointRow(label: string, profile: string | undefined, registered: string | undefined): string {
    const mine = profile ?? `${D}(not set)${R}`;
    if (registered === undefined) return row(label, mine);
    if (registered === profile) return row(label, `${mine}  ${G}✓ registered${R}`);
    return row(label, `${mine}  ${E}✗ registered: ${registered}${R}`);
}

function storeRow(node: TrackedNode, reveal: boolean): string {
    if (!node.stateStore) return row('state store', `${Y}none: the node holds no secrets and takes no part in DKG/DKR${R}`);
    let backend: string;
    try { backend = storeBackend(node.stateStore); } catch (e) { return row('state store', `${E}${(e as Error).message}${R}`); }
    return row('state store', `${backend}  ${reveal ? node.stateStore : redactStoreUrl(node.stateStore)}`);
}

/** The profile's endpoints next to the ones registered in the core (`worker_config`), and the state store. */
function endpointsSection(node: TrackedNode, registered: RegisteredEndpoints, reveal: boolean): string[] {
    const onChain = registered instanceof Error || registered === null ? undefined : registered;
    const note = registered instanceof Error
        ? [`  ${E}Could not read the registered endpoints: ${registered.message}${R}`]
        : registered === null ? [`  ${Y}No endpoints registered on chain yet: the node registers them when it starts.${R}`] : [];
    return [
        `${B}Endpoints${R}  ${D}(profile; on chain: core worker_config)${R}`,
        endpointRow('user endpoint', node.userEndpoint, onChain?.user),
        endpointRow('peer endpoint', node.peerEndpoint, onChain?.peer),
        ...note,
        storeRow(node, reveal), '',
    ];
}

function membership(node: TrackedNode, view: networkView.StateView): string {
    const idx = view.nodeIndex(AccountAddress.fromString(node.accountAddr));
    if (idx < 0) return `${D}not in committee${R}`;
    const n = view.nodes[idx]!;
    const endpoint = n.endpoint === undefined
        ? (view.epochChange ? `  ${Y}no endpoint registered for this epoch${R}` : '')
        : (node.userEndpoint && n.endpoint !== node.userEndpoint ? `  ${Y}this epoch lists the user endpoint ${n.endpoint}, not the profile's${R}` : '');
    const key = view.epochChange && !n.epochKey ? `  ${Y}no key registered for this epoch${R}` : '';
    return `${G}committee member${R}${endpoint}${key}`;
}

function networkSection(node: TrackedNode, view: networkView.StateView | Error): string[] {
    if (view instanceof Error) return [`${E}Network error: ${view.message}${R}`, ''];
    const idx = view.nodeIndex(AccountAddress.fromString(node.accountAddr));
    const lines = [
        `${B}Network${R}  ${deriveRpcLabel(node.rpcUrl)}  |  Epoch ${view.epoch}  ${epochTimer(view)}`,
        `  ACE contract : ${view.version.toStringLong()}`,
        `  Status       : ${membership(node, view)}`,
    ];
    const active = view.activeProposals();
    if (active.length === 0) return [...lines, '  Proposals    : none', ''];
    const voted = (p: networkView.ProposalView) => idx >= 0 && p.votes[idx] === true;
    lines.push(`  Proposals    : ${active.length} active  (voted on ${active.filter(a => voted(a.proposal)).length}/${active.length})`);
    for (const { proposal } of active) {
        const sess = proposal.votingSession.toStringLong();
        lines.push(`    ${C}${sess}${R}  ${voted(proposal) ? `${G}voted${R}` : `${D}not voted${R}`}`);
        lines.push(`    ${D}→ ${CLI} proposal review -s ${sess}  or  ${CLI} proposal vote ${sess} [--profile ${node.alias ?? '<alias>'}]${R}`);
    }
    return [...lines, ''];
}

function localProcess(node: TrackedNode): string[] {
    const pid = node.local?.pid;
    const alive = pid ? isLocalNodeAlive(pid) : false;
    const status = pid ? (alive ? `${G}running  pid=${pid}${R}` : `${E}stopped  (was pid=${pid})${R}`) : `${D}not started${R}`;
    return [
        `${B}Process${R}  local build  ${status}`,
        ...(node.local?.logFile ? [`  Log: ${node.local.logFile}`] : []),
        ...(alive ? [] : [`  ${D}Run \`${CLI} node edit\` to restart.${R}`]),
    ];
}

function deploymentSection(node: TrackedNode, diff: DiffRow[] | Error | null): string[] {
    if (node.platform === 'local' && node.local) return localProcess(node);
    if (node.mode === 'metadata-management-only') {
        return [`${B}Deployment${R}  ${deployLabel(node)}`,
            `  ${D}Credentials and on-chain metadata are managed by this profile; runtime changes require the external deployment system.${R}`];
    }
    if (!node.platform) return [`${D}No deployment platform configured.${R}`];
    if (diff instanceof Error) return [`${B}Deployment${R}  ${deployLabel(node)}`, `  ${E}Error: ${diff.message}${R}`];
    if (diff === null) return [];
    const outdated = diff.filter(r => !r.match);
    const status = outdated.length === 0 ? `${G}✓ all fields match${R}` : `${E}✗ ${outdated.length} field(s) outdated${R}`;
    const lines = [`${B}Deployment${R}  ${deployLabel(node)}  ${status}`];
    if (outdated.length === 0) return lines;
    if (diff.some(r => r.service !== undefined)) {
        lines.push(...diffSection('[maintainer]', diff.filter(r => r.service === 'maintainer')));
        lines.push(...diffSection('[handler]', diff.filter(r => r.service === 'handler')));
    } else {
        lines.push(...diffSection(undefined, diff));
    }
    lines.push('', `  ${D}Run \`${CLI} node edit [--profile ${node.alias ?? '<alias>'}]\` to update profile and get new deploy command.${R}`);
    return lines;
}

/** The endpoints `worker_config` holds for a node; null if it registered none. */
export type RegisteredEndpoints = { user: string; peer: string } | null | Error;

/** What `node status` reads from the chain and the runtime. */
export interface NodeStatusData {
    view: networkView.StateView | Error;
    registered: RegisteredEndpoints;
    deployDiff: DiffRow[] | Error | null;
}

/** Profile credentials, endpoints, state store, committee membership and deployment drift of one node. */
export function renderNodeStatus(nodeKey: string, node: TrackedNode, data: NodeStatusData, reveal = false): string {
    return [
        ...credentials(nodeKey, node, reveal),
        ...endpointsSection(node, data.registered, reveal),
        ...networkSection(node, data.view),
        ...deploymentSection(node, data.deployDiff),
    ].join('\n');
}
