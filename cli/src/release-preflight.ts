// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Release preflight for commands that publish Move packages (`deployment new`, `contract deploy`).
 *
 * By default the repository must be a clean tree at a release tag (`vX.Y.Z`), so anyone can later
 * check out the tag and rebuild bit-identical bytecode (which `ace contract vet` does). For local
 * experiments only, `ACE_DEPLOYMENT_NEW_SKIP_TAG_CHECK=1` allows a dirty tree and, at an untagged
 * commit, takes the release version from `<repo>/NEXT_RELEASE` (tag `untagged-<sha>`).
 */

import { execFileSync } from 'child_process';
import { existsSync, readFileSync } from 'fs';
import * as path from 'path';

import { REPO_ROOT } from './deploy-contracts.js';

export const SKIP_TAG_CHECK_ENV = 'ACE_DEPLOYMENT_NEW_SKIP_TAG_CHECK';

export type ReleaseInfo = { tag: string; commit: string; version: string };

function git(args: string[]): string {
    return execFileSync('git', args, { cwd: REPO_ROOT, encoding: 'utf8' }).trim();
}

function preflightRelaxed(): boolean {
    const v = (process.env[SKIP_TAG_CHECK_ENV] ?? '').toLowerCase();
    return v === '1' || v === 'true' || v === 'yes';
}

/** First X.Y.Z on a non-empty line in repo-root `NEXT_RELEASE`. */
function readNextReleaseVersion(): string {
    const p = path.join(REPO_ROOT, 'NEXT_RELEASE');
    if (!existsSync(p)) {
        throw new Error(`Missing ${p} — required when HEAD has no release tag and ${SKIP_TAG_CHECK_ENV} is set.`);
    }
    const line = readFileSync(p, 'utf8').split(/\r?\n/).map(l => l.replace(/#.*$/, '').trim()).find(l => l.length > 0);
    if (!line) throw new Error(`${p} has no version line (expected a line like 2.0.1).`);
    const m = line.match(/^(\d+\.\d+\.\d+)/);
    if (!m) throw new Error(`${p} must contain semver X.Y.Z at the start of a line; got: ${line}`);
    return m[1]!;
}

function tagsAtHead(): string[] {
    return git(['tag', '--points-at', 'HEAD']).split('\n').filter(Boolean);
}

/**
 * This checkout's release number (X.Y.Z): the release tag at HEAD, else `NEXT_RELEASE`;
 * undefined if neither can be read.
 */
export function checkoutRelease(): string | undefined {
    let tags: string[] = [];
    try { tags = tagsAtHead(); } catch { /* not a git checkout */ }
    const tagged = tags.map(t => t.replace(/^v/, '')).find(t => /^\d+\.\d+\.\d+$/.test(t));
    if (tagged) return tagged;
    try { return readNextReleaseVersion(); } catch { return undefined; }
}

function requireCleanTree(command: string): void {
    let status: string;
    try {
        status = git(['status', '--porcelain']);
    } catch (e) {
        throw new Error(`\`git status\` failed — is ${REPO_ROOT} a git repository? (${(e as Error).message})`);
    }
    if (status.length > 0 && !preflightRelaxed()) {
        throw new Error(
            `Working tree is not clean — \`${command}\` requires a clean tree at a tagged commit.\n` +
            `Uncommitted/untracked changes:\n${status}\n\n` +
            `Local-only: export ${SKIP_TAG_CHECK_ENV}=1 to skip this check (and the tag-at-HEAD rule when untagged).`,
        );
    }
}

function untaggedError(command: string, commit: string): Error {
    return new Error(
        `HEAD (${commit.slice(0, 12)}) is not a tagged commit. \`${command}\` requires the current\n` +
        `commit to carry a release tag, so anyone can later \`git checkout <tag>\` and rebuild\n` +
        `bit-identical Move bytecode. Tag the commit and try again, e.g.:\n\n` +
        `    git tag v1.2.3\n` +
        `    git push origin v1.2.3\n\n` +
        `For local-only testing: export ${SKIP_TAG_CHECK_ENV}=1\n` +
        `(allows a dirty tree; if HEAD is untagged, version comes from NEXT_RELEASE; tag = untagged-<sha>).`,
    );
}

/** Check the repository state for `command` and return the release being published. */
export function releasePreflight(command: string): ReleaseInfo {
    requireCleanTree(command);
    const commit = git(['rev-parse', 'HEAD']);
    const tags = tagsAtHead();
    if (tags.length > 0) {
        const releaseTag = tags.find(t => /^v?\d+\.\d+\.\d+/.test(t)) ?? tags[0]!;
        const version = releaseTag.replace(/^v/, '');
        if (!/^\d+\.\d+\.\d+$/.test(version)) {
            throw new Error(
                `Tag at HEAD "${releaseTag}" is not a semver release tag (expected vX.Y.Z, e.g. v2.0.1). ` +
                `Either retag this commit or check out a real release tag and try again.`,
            );
        }
        return { tag: releaseTag, commit, version };
    }
    if (!preflightRelaxed()) throw untaggedError(command, commit);
    const version = readNextReleaseVersion();
    const tag = `untagged-${commit.slice(0, 12)}`;
    console.warn(`${SKIP_TAG_CHECK_ENV}: skipping release-tag requirement. Publishing at NEXT_RELEASE version ${version} (tag "${tag}").`);
    console.warn('Do not use this for production — create a real release tag for reproducible bytecode.\n');
    return { tag, commit, version };
}

/** Print the release block shown before publishing. */
export function printRelease(r: ReleaseInfo): void {
    const source = r.tag.startsWith('untagged-') ? 'from NEXT_RELEASE' : 'from the tag';
    console.log('Repository state:');
    console.log(`  tag    : ${r.tag}`);
    console.log(`  commit : ${r.commit.slice(0, 12)}`);
    console.log(`  release: ${r.version}  (${source}; stamped into every Move.toml)`);
    console.log();
}

/** The `# ace-build:` note stamped into each published `Move.toml`. */
export function buildNote(r: ReleaseInfo, aptosVersion: string): string {
    return `${r.tag} ${r.commit.slice(0, 12)}; ${aptosVersion}`;
}
