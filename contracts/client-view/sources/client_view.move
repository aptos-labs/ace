// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

module ace_version::client_view {
    use ace::core;
    use ace::network;
    use ace::pq_share_key;

    const E_RELEASE_NOT_ACTIVE: u64 = 1;

    // One snapshot for the SDK. Worker keys preserve the Core's committee order.
    #[view]
    public fun snapshot_v1(): (
        vector<u8>, u64, u64, u64, vector<vector<u8>>,
    ) {
        let (_, active) = core::active_version();
        assert!(active == @ace_version, E_RELEASE_NOT_ACTIVE);
        let (current, previous, pending) = network::pq_key_labels();
        let pq_keys = if (current == 0) {
            vector[]
        } else {
            network::serving_committee().map(|node| {
                if (pq_share_key::has_key_epoch(node, current)) {
                    pq_share_key::get_key_bcs(node, current)
                } else {
                    vector[]
                }
            })
        };
        (network::discovery_view_v0_bcs(), current, previous, pending, pq_keys)
    }
}
