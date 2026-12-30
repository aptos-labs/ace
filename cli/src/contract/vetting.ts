// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import type { Aptos } from '@aptos-labs/ts-sdk';

import { aptosCliVersion } from '../deploy-contracts.js';
import { formatError } from '../format-error.js';
import { fetchOnChainContract, type OnChainContract } from './on-chain.js';
import { localSourcesLabel, rebuildContract } from './rebuild.js';
import { checkAuthKey, checkRegistry, compareModules } from './vet.js';

export type VettingResult = {
    contract: string;
    passed: boolean;
    /** Why it fails (empty iff it passes). */
    problems: string[];
    /** Context: the deployer, what X's manifest says about its build, what the rebuild used. */
    notes: string[];
};

/** `release <version>; <ace-build note>` from a package manifest. */
function manifestSummary(manifest: string | undefined): string {
    if (!manifest) return 'no manifest';
    const release = manifest.match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1] ?? '?';
    const build = manifest.match(/^# ace-build: (.*)$/m)?.[1];
    return `release ${release}${build ? `; built with ${build}` : ''}`;
}

async function rebuildAndCompare(
    onChain: OnChainContract, contract: string, core: string, deployer: string, log: (line: string) => void,
): Promise<{ problems: string[]; notes: string[] }> {
    const notes = [`rebuilt from ${localSourcesLabel()} with ${await aptosCliVersion().catch(() => 'aptos (version unknown)')}`];
    const rebuilt = await rebuildContract({ contract, core, deployer, onPackage: dir => log(`  rebuilding ${dir} ...`) });
    const moduleProblems = compareModules(onChain.modules, rebuilt.flatMap(p => p.modules));
    const problems = [...checkRegistry(onChain.registry, rebuilt), ...moduleProblems];
    if (moduleProblems.length > 0) {
        notes.push(
            'Byte-for-byte equality needs the sources X was built from (check out its release) and the same ' +
            'aptos CLI / Move compiler version as its build; compare the two lines above.',
        );
    }
    return { problems, notes };
}

/**
 * Vet contract address `contract` for the deployment with core `core` (see `vet.ts` for the
 * rule). Never throws: a failed read or rebuild is a problem in the result.
 */
export async function vetContract(args: {
    aptos: Aptos;
    core: string;
    contract: string;
    log?: (line: string) => void;
}): Promise<VettingResult> {
    const { aptos, core, contract } = args;
    const log = args.log ?? (() => {});
    const result: VettingResult = { contract, passed: false, problems: [], notes: [] };
    try {
        log(`Reading ${contract} ...`);
        const onChain = await fetchOnChainContract(aptos, contract);
        result.problems.push(...checkAuthKey(onChain.authKey));
        result.notes.push(`its Network manifest: ${manifestSummary(onChain.manifests.get('Network'))}`);
        if (onChain.deployer === undefined) {
            result.problems.push('it has no network::deployer view: not an ACE contract (or its network package is missing)');
            return result;
        }
        result.notes.unshift(`deployer ${onChain.deployer}`);
        const compared = await rebuildAndCompare(onChain, contract, core, onChain.deployer, log);
        result.problems.push(...compared.problems);
        result.notes.push(...compared.notes);
    } catch (e) {
        result.problems.push(`vetting could not complete: ${formatError(e)}`);
    }
    result.passed = result.problems.length === 0;
    return result;
}

export function formatVetting(r: VettingResult): string[] {
    const head = r.passed
        ? `✓ ACE contract ${r.contract} passed vetting`
        : `✗ ACE contract ${r.contract} FAILED vetting:`;
    return [
        head,
        ...r.problems.map(p => `    - ${p}`),
        ...r.notes.map(n => `    (${n})`),
    ];
}
