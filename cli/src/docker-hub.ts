// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import { input } from '@inquirer/prompts';
import { escSelect } from './esc-select.js';
import { IMAGE_REPO, checkoutReleaseMajor, releaseImageTags } from './node-image.js';

export interface ImageTag {
    name: string;          // e.g. "2.1.0" or "5d0f5dc"
    lastUpdated: string;   // ISO timestamp
}

/** Docker Hub's page size limit. */
export const MAX_TAGS = 100;

export async function fetchTagsRaw(pageSize: number = 25): Promise<ImageTag[]> {
    const res = await fetch(
        `https://hub.docker.com/v2/repositories/${IMAGE_REPO}/tags?page_size=${pageSize}&ordering=last_updated`,
    );
    const data = await res.json() as { results: { name: string; last_updated: string }[] };
    return data.results.map(r => ({ name: r.name, lastUpdated: r.last_updated }));
}

/** The published images of this checkout's release major, highest first. */
async function fetchReleaseImages(major: number | undefined): Promise<string[]> {
    const tags = await fetchTagsRaw(MAX_TAGS);
    return releaseImageTags(tags.map(t => t.name), major).map(t => `${IMAGE_REPO}:${t}`);
}

/**
 * Pick an image among the published ones of this checkout's release major, or enter one.
 * Returns the selected image string, or undefined if the user cancelled with [Esc].
 */
export async function selectImage(currentImage?: string): Promise<string | undefined> {
    const major = checkoutReleaseMajor();
    let tags: string[] = [];

    while (true) {
        process.stdout.write(`Fetching published ${IMAGE_REPO} images of release ${major ?? '?'}.x...`);
        try {
            tags = await fetchReleaseImages(major);
            process.stdout.write(tags.length > 0 ? ' done\n' : ' none published yet\n');
        } catch {
            process.stdout.write(' (unavailable)\n');
        }

        const choices = [
            ...tags.map(t => ({ name: t, value: t })),
            { name: '+ Enter manually', value: '__manual__'  },
            { name: '↻ Refresh',        value: '__refresh__' },
            { name: '← Cancel',         value: '__cancel__'  },
        ];

        const selected = await escSelect({ message: 'Select image', choices });
        if (selected === '__refresh__') continue;
        if (selected === null || selected === '__cancel__') return undefined;
        if (selected !== '__manual__') return selected;

        // Manual entry — fall back to a plain text input
        const manual = (await input({
            message: `Image (e.g. ${IMAGE_REPO}:${major ?? 'X'}.0.0, or one you built)`,
            default: currentImage,
        })).trim();
        return manual || undefined;
    }
}
