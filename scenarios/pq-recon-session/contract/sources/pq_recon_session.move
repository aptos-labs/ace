// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Scenario-only. ACE creates `pq_recon` sessions only inside `pq_dkr`; this entry function lets
/// `test-pq-recon-protocol` create one on its own, from a transaction.
module scenario::pq_recon_session {
    use ace::pq_recon;
    use ace::pq_vss;

    /// `pq_recon::new_session(caller, holders, sources, infos)`, with `holder_infos` = BCS
    /// `vector<Option<HolderInfo>>` as `pq_vss::new_session_entry` takes it.
    entry fun new_session(caller: &signer, holders: vector<address>, sources: vector<address>, holder_infos: vector<u8>) {
        pq_recon::new_session(caller, holders, sources, pq_vss::parse_holder_infos(holder_infos));
    }
}
