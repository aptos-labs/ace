// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { missingImageError, newestReleaseImage, noReleaseImageNote, releaseImageTags } from './node-image.js';

const HUB = ['latest', '5.1.0', 'abc1234', '6.0.0', 'v6.2.0', '6.0.10', '6.1', '60.0.0', '6.1.0', '6.0.0-rc1', 'main'];

describe('node image of this release', () => {
    it('takes only X.Y.Z tags of the release major, highest first', () => {
        assert.deepEqual(releaseImageTags(HUB, 6), ['6.1.0', '6.0.10', '6.0.0']);
        assert.deepEqual(releaseImageTags(HUB, 5), ['5.1.0']);
        assert.equal(newestReleaseImage(HUB, 6), 'aptoslabs/ace-node:6.1.0');
    });

    it('has no default when no tag of the major is published, or the release is unknown', () => {
        const v5Only = ['latest', '5.1.0', '5.0.3', 'abc1234'];
        assert.equal(newestReleaseImage(v5Only, 6), undefined);
        assert.equal(newestReleaseImage([], 6), undefined);
        assert.equal(newestReleaseImage(HUB, undefined), undefined);
    });

    it('says how to build an image when there is none', () => {
        const note = noReleaseImageNote(6).join('\n');
        assert.match(note, /No published aptoslabs\/ace-node image of release 6\.x/);
        assert.match(note, /-f worker-components\/network-node\/Dockerfile/);
        assert.match(note, /NETWORK_NODE_FEATURES=state-store-all/);
        const error = missingImageError(6);
        assert.match(error, /^missing image \(--image\): .* release 6\.x/);
        assert.match(error, /worker-components\/network-node\/Dockerfile --build-arg NETWORK_NODE_FEATURES=state-store-all/);
    });
});
