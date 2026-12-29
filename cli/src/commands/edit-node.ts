// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * `ace node edit` — open the resolved node profile in `$EDITOR` as a TOML form.
 *
 * The form's schema is picked from the node's stored `(platform, mode)` pair —
 * the same schemes that `ace node new` offers. Identity / deployment-
 * binding fields (account, keys, deployment URL, platform, mode) are surfaced
 * as comments only; uncommenting them is rejected. To change those, recreate
 * the node profile.
 */

import { loadConfig, saveConfig, type TrackedNode } from '../config.js';
import { buildFromEditor } from '../editor.js';
import { resolveProfile } from '../resolve-profile.js';
import { schemeOf, generateTemplate, parseTemplate, type Scheme, type TemplateInputs, type ParsedNodeForm } from '../node-schemes/index.js';
import { runtimeDefaults } from '../node-schemes/defaults.js';
import { rpcUrlsNeedVpcEgress } from '../node-runtime/gcp.js';
import { s3Credentials } from '../node-runtime/launch.js';
import { redactStoreUrl } from '../node-runtime/state-store.js';
import { assertRuntime } from '../node-runtime/validate.js';
import { deployGcp, printMetadataRunCmd, startDocker, startLocal } from '../onboarding/start.js';

const D = '\x1b[2m', R = '\x1b[0m', Y = '\x1b[33m';

/** Convert a TrackedNode into the seed values shown in the template. */
function templateInputsFromNode(node: TrackedNode): TemplateInputs {
    return {
        identity: { accountAddr: node.accountAddr },
        blob: { rpcUrl: node.rpcUrl, aceAddr: node.aceAddr, rpcApiKey: node.rpcApiKey, gasStationKey: node.gasStationKey, nodeRpcUrl: node.nodeRpcUrl },
        defaults: {},
        existing: {
            ...node.gcp,
            alias:             node.alias,
            image:             node.image,
            rpcApiKey:         node.rpcApiKey,
            gasStationKey:     node.gasStationKey,
            chainRpc:          node.chainRpc,
            port:              node.docker?.port ?? node.local?.port,
            peerPort:          node.docker?.peerPort ?? node.local?.peerPort,
            containerName:     node.docker?.containerName,
            repoPath:          node.local?.repoPath,
            logMaxMb:          node.local?.logMaxMb,
            stateStore:        node.stateStore,
            s3AccessKeyId:     node.stateStoreS3?.accessKeyId,
            s3SecretAccessKey: node.stateStoreS3?.secretAccessKey,
            userEndpoint:      node.userEndpoint,
            peerEndpoint:      node.peerEndpoint,
        },
    };
}

function applyPlatformEdits(node: TrackedNode, edit: ParsedNodeForm): Pick<TrackedNode, 'gcp' | 'docker' | 'local'> {
    return {
        gcp: node.gcp && {
            project:               edit.project ?? node.gcp.project,
            region:                edit.region ?? node.gcp.region,
            maintainerServiceName: edit.maintainerServiceName ?? node.gcp.maintainerServiceName,
            handlerServiceName:    edit.handlerServiceName ?? node.gcp.handlerServiceName,
            handlerMaxInstances:   edit.handlerMaxInstances ?? node.gcp.handlerMaxInstances,
        },
        docker: node.docker && {
            containerName: edit.containerName ?? node.docker.containerName,
            port:          edit.port ?? node.docker.port,
            peerPort:      edit.peerPort ?? node.docker.peerPort,
        },
        local: node.local && {
            ...node.local,
            repoPath: edit.repoPath ?? node.local.repoPath,
            port:     edit.port ?? node.local.port,
            peerPort: edit.peerPort ?? node.local.peerPort,
            logMaxMb: edit.logMaxMb ?? node.local.logMaxMb,
        },
    };
}

/** An endpoint left unset falls back to the scheme's default for the new ports (local, Docker) or stays. */
function applyEdits(scheme: Scheme, node: TrackedNode, edit: ParsedNodeForm): TrackedNode {
    const platform = applyPlatformEdits(node, edit);
    const ports = platform.local ?? platform.docker;
    const d = runtimeDefaults(scheme, { accountAddr: node.accountAddr, port: ports?.port, peerPort: ports?.peerPort });
    return {
        ...node,
        ...platform,
        alias:         edit.alias,
        image:         edit.image ?? node.image,
        rpcApiKey:     edit.rpcApiKey,
        gasStationKey: edit.gasStationKey,
        chainRpc:      edit.chainRpc,
        stateStore:    edit.stateStore ?? node.stateStore,
        stateStoreS3:  scheme === 'gcp-cloudrun-microservices' ? s3Credentials(edit) : node.stateStoreS3,
        userEndpoint:  edit.userEndpoint ?? d.userEndpoint ?? node.userEndpoint,
        peerEndpoint:  edit.peerEndpoint ?? d.peerEndpoint ?? node.peerEndpoint,
    };
}

function diffSummary(before: TrackedNode, after: TrackedNode): string[] {
    const lines: string[] = [];
    const show = (k: string, a?: string, b?: string) => {
        if (a !== b) lines.push(`    ${k.padEnd(20)} ${a ?? '(unset)'} → ${b ?? '(unset)'}`);
    };
    for (const k of ['alias', 'userEndpoint', 'peerEndpoint', 'image', 'rpcApiKey', 'gasStationKey'] as const) show(k, before[k], after[k]);
    const store = (n: TrackedNode) => (n.stateStore ? redactStoreUrl(n.stateStore) : '(unset)');
    if (before.stateStore !== after.stateStore) lines.push(`    ${'stateStore'.padEnd(20)} ${store(before)} → ${store(after)}`);
    for (const k of ['stateStoreS3', 'chainRpc', 'gcp', 'docker', 'local'] as const) {
        if (JSON.stringify(before[k] ?? {}) !== JSON.stringify(after[k] ?? {})) lines.push(`    ${k.padEnd(20)} changed`);
    }
    return lines;
}

async function editForm(nodeKey: string, node: TrackedNode, scheme: Scheme): Promise<TrackedNode | null> {
    const warning =
        `⚠ The editor will display this node's API keys and state store URL in plaintext.\n` +
        `  Don't share-screen, paste into chat, or commit the file's contents while it's open.\n` +
        `  (Backed by a 0600 temp file that's deleted when you exit the editor.)\n`;
    const others = Object.entries(loadConfig().nodes).filter(([k]) => k !== nodeKey).map(([, n]) => n);
    return buildFromEditor(generateTemplate(scheme, templateInputsFromNode(node)), c => {
        const updated = applyEdits(scheme, node, parseTemplate(scheme, c));
        const ports = updated.local ?? updated.docker;
        assertRuntime(scheme, { ...updated, port: ports?.port, peerPort: ports?.peerPort }, others);
        return updated;
    }, { fileTag: 'node-edit', preWarning: warning });
}

/** Re-deploy (GCP), restart (Docker, local), or print the run command (metadata only). */
async function applyRuntime(scheme: Scheme, nodeKey: string, node: TrackedNode): Promise<void> {
    switch (scheme) {
        case 'metadata-management-only':
            console.log('This CLI only saved local profile metadata; it did not update a running service.');
            console.log('Not automatic: the node registers its endpoints at startup; restart it with the new ones.');
            return printMetadataRunCmd(node);
        case 'gcp-cloudrun-microservices':
            if (rpcUrlsNeedVpcEgress(node.chainRpc)) {
                console.log(`${D}A private RPC URL was detected; the script adds --network/--subnet/--vpc-egress so Cloud Run can reach it via VPC.${R}`);
            }
            await deployGcp(node, { nonInteractive: false });
            return;
        case 'docker-monolith':
            await startDocker(node, { nonInteractive: false }, true);
            return;
        case 'local-build-monolith': {
            const { pid } = await startLocal(nodeKey, node);
            const config = loadConfig();
            const saved = config.nodes[nodeKey];
            if (saved?.local) saved.local.pid = pid;
            saveConfig(config);
        }
    }
}

export async function editNodeCommand(opts: { profile?: string; account?: string }): Promise<void> {
    const { nodeKey, node } = resolveProfile(opts.profile, opts.account);
    const label = node.alias ?? nodeKey;
    const scheme = schemeOf(node);
    console.log(`\nEditing node: ${label} (scheme: ${scheme})\n`);

    const updatedNode = await editForm(nodeKey, node, scheme);
    if (!updatedNode) return;
    const changes = diffSummary(node, updatedNode);
    if (changes.length === 0) {
        console.log('No effective changes — nothing to save.');
        return;
    }
    const config = loadConfig();
    config.nodes[nodeKey] = updatedNode;
    saveConfig(config);
    console.log(`\n✓ Profile "${label}" saved:\n${changes.join('\n')}\n`);
    if (node.stateStore && node.stateStore !== updatedNode.stateStore) {
        console.log(`${Y}⚠ The node now opens another state store: it holds no shares there until the next resharing ` +
            `(docs/operators/state-store.md, "What happens on state loss").${R}\n`);
    }
    await applyRuntime(scheme, nodeKey, updatedNode);
}
