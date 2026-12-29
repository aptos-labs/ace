// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * `ace node new`: a fresh account, the deployment it joins, a scheme, the form (an editor, or the
 * flags), then the runtime: a node with a state store and its two endpoints.
 */

import { generateProfile, type NodeProfile } from '../new-profile.js';
import { buildFromEditor } from '../editor.js';
import { loadConfig, makeNodeKey, type TrackedNode } from '../config.js';
import {
    defaultsFor, generateTemplate, parseTemplate, pickScheme, platformOf, type ParsedNodeForm, type Scheme, type TemplateInputs,
} from '../node-schemes/index.js';
import { dockerRpcUrl } from '../node-runtime/docker.js';
import { gcsStoreHints } from '../node-runtime/gcp.js';
import { allocatePorts, localProfilePorts, portIsFree, portsTakenBy } from '../node-runtime/ports.js';
import { storeBackend } from '../node-runtime/state-store.js';
import { assertRuntime } from '../node-runtime/validate.js';
import { ensureAccountFunded, needsManualFunding } from './funding.js';
import {
    defaultGcpProject, defaultRepoPath, latestReleaseImage, networkDetailsFromOptions, promptNetworkDetails, type NetworkDetails,
} from './network.js';
import { isNonInteractiveNodeNew, parsedFormFromOptions, schemeFromOptions, type NodeNewOptions } from './options.js';
import { nodeFromForm } from './profile.js';
import { startRuntime } from './runtime.js';

export { isNonInteractiveNodeNew, type NodeNewOptions } from './options.js';

interface Setup {
    nonInteractive: boolean;
    net: NetworkDetails;
    scheme: Scheme;
    profile: NodeProfile;
    others: TrackedNode[];
}

async function templateInputs(s: Setup, options: NodeNewOptions): Promise<TemplateInputs> {
    const platform = platformOf(s.scheme);
    const onThisMachine = platform === 'local' || platform === 'docker';
    const given = options.port && options.peerPort;
    const ports = onThisMachine && !given ? (await allocatePorts(2, localProfilePorts(s.others))).map(String) as [string, string] : undefined;
    const image = s.scheme === 'metadata-management-only' || platform === 'local' ? undefined : options.image ?? await latestReleaseImage();
    return {
        identity: { accountAddr: s.profile.accountAddr },
        blob: { ...s.net, nodeRpcUrl: platform === 'docker' ? dockerRpcUrl(s.net.rpcUrl) : undefined },
        defaults: defaultsFor(s.scheme, s.net, s.profile, image, {
            defaultGcpProject: platform === 'gcp' ? defaultGcpProject() : undefined,
            defaultRepoPath:   platform === 'local' ? defaultRepoPath() : undefined,
            ports,
        }),
    };
}

/** The form, checked: from the flags, or edited in `$EDITOR`. */
async function collectNode(s: Setup, options: NodeNewOptions): Promise<TrackedNode> {
    const t = await templateInputs(s, options);
    if (s.scheme === 'gcp-cloudrun-microservices' && !options.stateStore) console.log(`\n${gcsStoreHints().join('\n')}\n`);
    const toNode = (form: ParsedNodeForm): TrackedNode => {
        const node = nodeFromForm(s.scheme, form, s.net, s.profile, t.blob.nodeRpcUrl);
        assertRuntime(s.scheme, { ...node, port: node.local?.port ?? node.docker?.port, peerPort: node.local?.peerPort ?? node.docker?.peerPort }, s.others);
        return node;
    };
    const node = s.nonInteractive
        ? toNode(parsedFormFromOptions(options, s.scheme, t.defaults, s.net))
        : await buildFromEditor(generateTemplate(s.scheme, t), c => toNode(parseTemplate(s.scheme, c)), {
            fileTag: 'node-new', acceptUnmodified: true,
        });
    if (!node) throw new Error('Cancelled (no changes saved).');
    await assertPortsFree(node);
    return node;
}

/** A node on this machine starts on ports nothing else holds. */
async function assertPortsFree(node: TrackedNode): Promise<void> {
    const ports = node.local ?? node.docker;
    if (!ports) return;
    for (const p of portsTakenBy([Number(ports.port), Number(ports.peerPort)])) {
        if (!(await portIsFree(p))) throw new Error(`Port ${p} is in use on this machine (the node takes each port and port + 1000).`);
    }
}

async function setup(options: NodeNewOptions): Promise<Setup> {
    const nonInteractive = isNonInteractiveNodeNew(options);
    console.log('\n  ACE Node Setup\n');
    console.log('Generating the node account...\n');
    const profile = await generateProfile();
    console.log(`  Account address : ${profile.accountAddr}\n`);
    const net = nonInteractive ? networkDetailsFromOptions(options) : await promptNetworkDetails();
    const isLocalnet = /localhost|127\.0\.0\.1/.test(net.rpcUrl);
    const scheme = nonInteractive ? schemeFromOptions(options, isLocalnet) : await pickScheme({ isLocalnet });
    if (!scheme) throw new Error('Cancelled (no scheme picked).');
    return { nonInteractive, net, scheme, profile, others: Object.values(loadConfig().nodes) };
}

/** Full guided wizard for adding a new node you control. */
export async function runOnboarding(options: NodeNewOptions = {}): Promise<{ nodeKey: string; node: TrackedNode }> {
    const s = await setup(options);
    const node = await collectNode(s, options);
    if (s.nonInteractive && !node.gasStationKey && needsManualFunding(node.rpcUrl)) {
        throw new Error(
            'Non-interactive node new requires a gas station key for testnet/mainnet/shelbynet/shelby-private-beta because it generates a fresh account. ' +
            'Pass --gas-station-key or use a deployment profile with gasStationApiKey.',
        );
    }
    // The node registers its endpoints at startup: its account must be able to pay by then.
    await ensureAccountFunded(node.rpcUrl, node.accountAddr, node.rpcApiKey, node.gasStationKey);
    const nodeKey = makeNodeKey(node.rpcUrl, node.aceAddr, node.accountAddr);
    await startRuntime(s.scheme, nodeKey, node, { nonInteractive: s.nonInteractive, yes: options.yes, json: options.json });

    console.log(`\nState store: ${storeBackend(node.stateStore!)}. User endpoint: ${node.userEndpoint}. Peer endpoint: ${node.peerEndpoint}.`);
    console.log('The node registers both endpoints in the core (worker_config) when it starts; `node status` shows them.\n');
    console.log('To join the committee, share this line with the deployment operator (first committee)');
    console.log('or with a committee member (who proposes adding you):\n');
    console.log(`  ${node.accountAddr} ${node.userEndpoint}\n`);
    return { nodeKey, node };
}
