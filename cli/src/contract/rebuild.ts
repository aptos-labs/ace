// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from 'child_process';
import { readFileSync } from 'fs';
import * as path from 'path';

import {
    CONTRACTS_ROOT,
    REPO_ROOT,
    CONTRACT_PACKAGES,
    contractNamedAddresses,
    prepareScratch,
    removeScratch,
    runAptos,
} from '../deploy-contracts.js';
import { parsePublishPayload, type BuiltPackage } from './payload.js';

/**
 * Rebuild a contract's packages from the local Move sources (`<repo>/contracts`) with the
 * contract's named addresses, as `aptos move publish` would publish them: one
 * `aptos move build-publish-payload` per package. The build runs in a scratch copy, so the
 * checkout gets no build outputs.
 */
export async function rebuildContract(args: {
    contract: string;
    core: string;
    deployer: string;
    onPackage?: (dir: string) => void;
}): Promise<BuiltPackage[]> {
    const scratch = prepareScratch();
    try {
        const built: BuiltPackage[] = [];
        for (const dir of CONTRACT_PACKAGES) {
            args.onPackage?.(dir);
            const jsonFile = path.join(scratch.root, `${dir}.json`);
            await runAptos([
                'move', 'build-publish-payload',
                '--package-dir', path.join(scratch.contractsDir, dir),
                '--named-addresses', contractNamedAddresses(args),
                '--skip-fetch-latest-git-deps',
                '--json-output-file', jsonFile,
                '--assume-yes',
            ], { capture: true });
            built.push(parsePublishPayload(JSON.parse(readFileSync(jsonFile, 'utf8'))));
        }
        return built;
    } finally {
        removeScratch(scratch);
    }
}

/** Where the local sources come from: `contracts/` at `git describe` of the checkout. */
export function localSourcesLabel(): string {
    try {
        const described = execFileSync('git', ['describe', '--tags', '--always', '--dirty'], {
            cwd: REPO_ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
        }).trim();
        return `${CONTRACTS_ROOT} at ${described}`;
    } catch {
        return CONTRACTS_ROOT;
    }
}
