// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

#[test_only]
module ace::handoff_tests {
    use std::option::{none, some};
    use std::string::utf8;
    use ace::handoff;
    use ace::pke;
    use ace::pq_share_key;
    use ace::secret_usage;

    fun sample(): handoff::Handoff {
        let key = pke::enc_key_from_bytes(pq_share_key::test_xwing_ek_bytes(3));
        handoff::new_v1(
            7, 1_000, 60_000_000,
            vector[@0xa1, @0xa2, @0xa3, @0xa4],
            vector[utf8(b"http://a"), utf8(b"http://b"), utf8(b"http://c"), utf8(b"http://d")],
            @0xec7,
            vector[some(key), none(), some(key), some(key)],
            @0xec6,
            vector[secret_usage::new_secret(@0x5e, @0x5f, 16, utf8(b"note"))],
        )
    }

    #[test]
    /// Encode, decode, and unpack give back every field.
    fun test_round_trip() {
        let h = sample();
        let bytes = handoff::to_bcs(&h);
        assert!(bytes[0] == 0, 0); // variant V1
        let decoded = handoff::from_bcs(bytes);
        assert!(decoded == h, 1);
        let (epoch, start, duration, nodes, endpoints, ec, keys, previous, secrets) = handoff::unpack(decoded);
        assert!(epoch == 7 && start == 1_000 && duration == 60_000_000 && nodes.length() == 4, 2);
        assert!(endpoints[1] == utf8(b"http://b") && ec == @0xec7 && previous == @0xec6, 3);
        assert!(keys[1].is_none() && keys[0] == some(pke::enc_key_from_bytes(pq_share_key::test_xwing_ek_bytes(3))), 4);
        assert!(secret_usage::secret_session(&secrets[0]) == @0x5f, 5);
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::handoff)]
    fun test_unknown_variant_rejected() {
        let bytes = handoff::to_bcs(&sample());
        bytes[0] = 1;
        handoff::from_bcs(bytes);
    }

    #[test]
    #[expected_failure(abort_code = 0x10001, location = ace::handoff)]
    fun test_trailing_bytes_rejected() {
        let bytes = handoff::to_bcs(&sample());
        bytes.push_back(0);
        handoff::from_bcs(bytes);
    }
}
