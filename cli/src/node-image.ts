// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * Which `aptoslabs/ace-node` images a node of this checkout may default to: the published
 * `X.Y.Z` tags whose major is the major of this checkout's release (the release tag at HEAD,
 * else `NEXT_RELEASE`). A node of another major cannot run this release's contracts.
 */

import { CLI } from './cli-name.js';
import { checkoutRelease } from './release-preflight.js';

export const IMAGE_REPO = 'aptoslabs/ace-node';

/** The major of this checkout's release; undefined if the release cannot be read. */
export function checkoutReleaseMajor(): number | undefined {
    const release = checkoutRelease();
    return release === undefined ? undefined : Number(release.split('.')[0]);
}

function semver(tag: string): [number, number, number] | undefined {
    const m = tag.match(/^(\d+)\.(\d+)\.(\d+)$/);
    return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : undefined;
}

/** The `X.Y.Z` tags among `tags` with major `major`, highest release first. */
export function releaseImageTags(tags: string[], major: number | undefined): string[] {
    const matching = tags.flatMap(t => {
        const v = semver(t);
        return v && v[0] === major ? [{ t, v }] : [];
    });
    matching.sort((a, b) => b.v[0] - a.v[0] || b.v[1] - a.v[1] || b.v[2] - a.v[2]);
    return matching.map(m => m.t);
}

/** The image of the highest matching tag among `tags`; undefined if none matches. */
export function newestReleaseImage(tags: string[], major: number | undefined): string | undefined {
    const [newest] = releaseImageTags(tags, major);
    return newest === undefined ? undefined : `${IMAGE_REPO}:${newest}`;
}

function releaseLabel(major: number | undefined): string {
    return major === undefined ? 'this checkout\'s release' : `release ${major}.x`;
}

/** How to build an image from this checkout: form comment lines, one command split over two. */
export const BUILD_IMAGE_LINES = [
    'docker build -f worker-components/network-node/Dockerfile \\',
    '  --build-arg NETWORK_NODE_FEATURES=state-store-all -t <image> .',
];

/** The comment of a form's empty `image` line: none of this release is published. */
export function noReleaseImageNote(major: number | undefined): string[] {
    return [
        `Docker image. No published ${IMAGE_REPO} image of ${releaseLabel(major)} was found`,
        `(\`${CLI} image ls\` lists the tags on Docker Hub). To build one, from the repository root:`,
        ...BUILD_IMAGE_LINES,
        'For Cloud Run, push it to a registry Cloud Run can pull from. Then set it here.',
    ];
}

/** Why a Docker or Cloud Run node without an image is refused. */
export function missingImageError(major: number | undefined): string {
    return `missing image (--image): set an ${IMAGE_REPO} image of ${releaseLabel(major)} (\`${CLI} image ls\` ` +
        'lists the published tags), or build one from the repository root with `docker build -f ' +
        'worker-components/network-node/Dockerfile --build-arg NETWORK_NODE_FEATURES=state-store-all -t <image> .` ' +
        '(for Cloud Run, push it to a registry Cloud Run can pull from)';
}
