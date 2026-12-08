// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// Post-quantum VSS session: k-batched Π_LA hash-commitment VSS over R_q, run per CRT slot.
/// See docs/proposals/pq-threshold-prf.md §2.3, §5.1-§5.3. No `group::Element` anywhere.
///
/// Shares never touch the chain. The dealer sends `ct_k = X-Wing.Enc(epk_k, opening_k)` to
/// recipient k point-to-point. On chain go only:
/// - the dealer contribution (`DealerContributionPq0`): per-recipient hash commitments `c_k`,
///   per-recipient ciphertext digests `SHA3-256(ct_k)`, and the public polynomial `z` (t R_q
///   elements, posted over several transactions because t * 10 KB can exceed the 64 KB
///   transaction limit);
/// - ACKs ("I verified and durably stored my share");
/// - on complaint (missing ACK), a public reveal of the recipient's opening, chunked over many
///   transactions, which the chain verifies against `c_k` and `z`.
/// A dealer that does not complete is simply never `completed()`, so `pq_dkg` / `pq_dkr` leave
/// it out of the qualified set Q.
///
/// ## Threshold
///
/// Derived from the number of recipients n, never configured: f = floor((n-1)/3), t = f+1
/// (§3.4). n must be in [MIN_COMMITTEE_SIZE, MAX_COMMITTEE_SIZE] = [4, 20], so t is in [2, 7].
///
/// ## Wire formats (proposal §11 item 5; must match the off-chain implementation)
///
/// - R_q element: see `ace::pq_rq` (1280 little-endian u64 limbs, coefficient form, canonical).
/// - Opening for recipient k (0-based position in `share_holders`, evaluation point
///   beta_k = zeta_32^k = X^(16k)): OPENING_ELEMENTS = 50 elements
///   e_0..e_48 = f^(1)(beta_k)..f^(49)(beta_k) (the module-rank-49 secret vector), e_49 = r(beta_k),
///   plus a 32-byte salt gamma_k.
/// - leaf_m = SHA3-256(BCS(e_m)) (BCS of `vector<u64>`: ULEB128(1280) || limbs as u64 LE).
/// - c_k = SHA3-256("ACE-PQVSS-v1/commit" || BCS(session_addr) || BCS(k: u64) || gamma_k
///                  || leaf_0 || ... || leaf_49).
///   The two-level hash lets the chain verify a reveal chunk by chunk (no incremental SHA3 in Move).
/// - challenge_seed = SHA3-256("ACE-PQVSS-v1/challenge" || BCS(session_addr) || c_0 || ... || c_{n-1}).
/// - d_m = u256 from SHA3-256(challenge_seed || BCS(m: u64)) read as little-endian, m in 0..49.
///   d_m < 2^256 < q. The r term has coefficient 1.
/// - z = r + sum_{m<49} d_m f^(m+1), coefficient-wise (scalar times ring element), so
///   z(beta_k) = e_49 + sum_{m<49} d_m e_m is exactly what recipient k (and, on reveal, the chain)
///   checks. A scalar d_m acts as the same challenge in every CRT slot, which is the per-slot
///   k-batched Π_LA relation.
/// - ct digest = SHA3-256(BCS(pke::Ciphertext)) of the X-Wing ciphertext the dealer sends.
module ace::pq_vss {
    use std::bcs;
    use std::error;
    use std::hash::sha3_256;
    use std::signer::address_of;
    use std::vector::range;
    use aptos_framework::event;
    use aptos_framework::object::{Self, ExtendRef};
    use aptos_framework::timestamp;
    use aptos_std::from_bcs;
    use aptos_std::table::{Self, Table};
    use ace::pq_rq;
    use ace::pq_share_key;

    // ── Error codes ──────────────────────────────────────────────────────────

    const E_INVALID_COMMITTEE_SIZE: u64 = 1;
    const E_DUPLICATE_SHARE_HOLDER: u64 = 2;
    const E_RECIPIENT_HAS_NO_SHARE_KEY: u64 = 3;
    const E_ONLY_DEALER_CAN_DO_THIS: u64 = 4;
    const E_WRONG_STATE: u64 = 5;
    const E_INVALID_CONTRIBUTION: u64 = 6;
    const E_RECIPIENT_NOT_FOUND: u64 = 7;
    const E_ALREADY_ACKED: u64 = 8;
    const E_TOO_EARLY_TO_REVEAL: u64 = 9;
    const E_NOT_ENOUGH_ACKS: u64 = 10;
    const E_NOTHING_TO_REVEAL: u64 = 11;
    const E_INVALID_REVEAL_CHUNK: u64 = 12;
    const E_NOT_COMPLETED: u64 = 13;

    // ── Protocol constants ───────────────────────────────────────────────────

    const MIN_COMMITTEE_SIZE: u64 = 4;
    /// §3.1: K = 32 evaluation points, of which at most 20 are used.
    const MAX_COMMITTEE_SIZE: u64 = 20;
    /// Module rank n of the PRF key r in R_q^n (§3.3).
    const MODULE_RANK: u64 = 49;
    /// Elements in one opening: MODULE_RANK secret components + the Π_LA mask r(beta_k).
    const OPENING_ELEMENTS: u64 = 50;
    /// Max R_q elements per transaction: 5 * 10242 B = 51210 B, under the 64 KB tx limit.
    const MAX_ELEMENTS_PER_TX: u64 = 5;
    const SALT_BYTES: u64 = 32;
    const DIGEST_BYTES: u64 = 32;

    /// Same as v5's `vss::ACK_WINDOW_MICROS` (localnet value).
    const ACK_WINDOW_MICROS: u64 = 10_000_000;

    const STATE__DEALER_COMMIT: u8 = 0;
    const STATE__DEALER_POST_Z: u8 = 1;
    const STATE__RECIPIENT_ACK: u8 = 2;
    const STATE__DEALER_REVEAL: u8 = 3;
    const STATE__SUCCESS: u8 = 4;
    const STATE__FAILED: u8 = 5;

    const DOMAIN_COMMIT: vector<u8> = b"ACE-PQVSS-v1/commit";
    const DOMAIN_CHALLENGE: vector<u8> = b"ACE-PQVSS-v1/challenge";

    // ── On-chain session state ───────────────────────────────────────────────

    /// Small, frequently read session state.
    struct Session has key {
        dealer: address,
        share_holders: vector<address>,
        /// Derived: floor((n-1)/3) + 1.
        threshold: u64,
        /// share_holders[k]'s `pq_share_key` key_epoch pinned at session creation; the dealer
        /// encrypts ct_k to `pq_share_key::get_key(share_holders[k], recipient_key_epochs[k])`.
        recipient_key_epochs: vector<u64>,
        state_code: u8,
        /// When z was completed (ACK window start).
        deal_time_micros: u64,
        /// c_k, 32 bytes each. Empty until the dealer commits.
        commitments: vector<vector<u8>>,
        /// SHA3-256 of ct_k, 32 bytes each. Empty until the dealer commits.
        ct_digests: vector<vector<u8>>,
        challenge_seed: vector<u8>,
        /// Number of z elements posted so far (complete when == threshold).
        num_z_posted: u64,
        share_holder_acks: vector<bool>,
        /// reveal_verified[k]: the opening for k was publicly revealed and verified.
        reveal_verified: vector<bool>,
    }

    /// The public Π_LA polynomial z (t R_q elements, ~10 KB each). Kept apart from `Session` so
    /// polling `completed()` does not load it.
    struct PublicPolynomial has key {
        z: vector<vector<u64>>,
    }

    struct SignerStore has key {
        extend_ref: ExtendRef,
    }

    /// Verification progress of one recipient's reveal.
    struct RevealProgress has store, drop {
        next_element: u64,
        salt: vector<u8>,
        /// leaf_0 || leaf_1 || ... (32 bytes each) of the elements received so far.
        leaves: vector<u8>,
        /// sum_m d_m e_m over the elements received so far (d_49 = 1).
        acc: vector<u64>,
    }

    /// Created on the first reveal. Revealed elements are stored so a recipient that missed
    /// the point-to-point delivery can read its share from chain state.
    struct RevealStore has key {
        progress: Table<u64, RevealProgress>,
        /// key = recipient_idx * OPENING_ELEMENTS + element_idx.
        elements: Table<u64, vector<u64>>,
        salts: Table<u64, vector<u8>>,
    }

    #[event]
    struct SessionCreated has drop, store {
        session_addr: address,
    }

    // ── Threshold policy ─────────────────────────────────────────────────────

    #[view]
    public fun min_committee_size(): u64 { MIN_COMMITTEE_SIZE }

    #[view]
    public fun max_committee_size(): u64 { MAX_COMMITTEE_SIZE }

    /// True iff a committee of `n` nodes may hold a PQ secret.
    public fun committee_size_supported(n: u64): bool {
        n >= MIN_COMMITTEE_SIZE && n <= MAX_COMMITTEE_SIZE
    }

    #[view]
    /// Derived threshold t = floor((n-1)/3) + 1 for a PQ committee of n nodes (§3.4).
    public fun derived_threshold(n: u64): u64 {
        assert!(committee_size_supported(n), error::invalid_argument(E_INVALID_COMMITTEE_SIZE));
        (n - 1) / 3 + 1
    }

    #[view]
    /// Tolerated faults f = floor((n-1)/3).
    public fun derived_fault_bound(n: u64): u64 {
        derived_threshold(n) - 1
    }

    // ── Session creation ─────────────────────────────────────────────────────

    /// Create a session where `dealer` shares toward `share_holders`. The threshold is derived
    /// from `share_holders.length()`. Every share holder needs a registered `pq_share_key`.
    public fun new_session(caller: &signer, dealer: address, share_holders: vector<address>): address {
        let n = share_holders.length();
        let threshold = derived_threshold(n);
        range(0, n).for_each(|i| {
            range(i + 1, n).for_each(|j| {
                assert!(share_holders[i] != share_holders[j], error::invalid_argument(E_DUPLICATE_SHARE_HOLDER));
            });
        });
        let recipient_key_epochs = share_holders.map_ref(|holder| {
            assert!(pq_share_key::has_key(*holder), error::invalid_argument(E_RECIPIENT_HAS_NO_SHARE_KEY));
            pq_share_key::latest_key_epoch(*holder)
        });

        let object_ref = object::create_sticky_object(address_of(caller));
        let object_signer = object_ref.generate_signer();
        let extend_ref = object_ref.generate_extend_ref();
        let session_addr = object_ref.address_from_constructor_ref();
        move_to(&object_signer, Session {
            dealer,
            share_holders,
            threshold,
            recipient_key_epochs,
            state_code: STATE__DEALER_COMMIT,
            deal_time_micros: 0,
            commitments: vector[],
            ct_digests: vector[],
            challenge_seed: vector[],
            num_z_posted: 0,
            share_holder_acks: range(0, n).map(|_| false),
            reveal_verified: range(0, n).map(|_| false),
        });
        move_to(&object_signer, PublicPolynomial { z: vector[] });
        move_to(&object_signer, SignerStore { extend_ref });
        event::emit(SessionCreated { session_addr });
        session_addr
    }

    // ── Dealer: contribution ─────────────────────────────────────────────────

    /// First part of `DealerContributionPq0`: per-recipient commitments and ciphertext digests.
    /// Fixes the Π_LA challenge.
    entry fun on_dealer_commit(
        dealer: &signer,
        session_addr: address,
        commitments: vector<vector<u8>>,
        ct_digests: vector<vector<u8>>,
    ) acquires Session {
        let session = &mut Session[session_addr];
        assert!(address_of(dealer) == session.dealer, error::permission_denied(E_ONLY_DEALER_CAN_DO_THIS));
        assert!(session.state_code == STATE__DEALER_COMMIT, error::invalid_state(E_WRONG_STATE));
        let n = session.share_holders.length();
        assert!(commitments.length() == n && ct_digests.length() == n, error::invalid_argument(E_INVALID_CONTRIBUTION));
        assert!(commitments.all(|c| c.length() == DIGEST_BYTES), error::invalid_argument(E_INVALID_CONTRIBUTION));
        assert!(ct_digests.all(|c| c.length() == DIGEST_BYTES), error::invalid_argument(E_INVALID_CONTRIBUTION));
        session.challenge_seed = compute_challenge_seed(session_addr, &commitments);
        session.commitments = commitments;
        session.ct_digests = ct_digests;
        session.state_code = STATE__DEALER_POST_Z;
    }

    /// Second part of `DealerContributionPq0`: the next coefficients of z, in order
    /// (z_0 first), at most MAX_ELEMENTS_PER_TX per call. Once all t are posted, the ACK window
    /// opens.
    entry fun on_dealer_post_z(
        dealer: &signer,
        session_addr: address,
        elements: vector<vector<u64>>,
    ) acquires Session, PublicPolynomial {
        let session = &mut Session[session_addr];
        assert!(address_of(dealer) == session.dealer, error::permission_denied(E_ONLY_DEALER_CAN_DO_THIS));
        assert!(session.state_code == STATE__DEALER_POST_Z, error::invalid_state(E_WRONG_STATE));
        let num = elements.length();
        assert!(num > 0 && num <= MAX_ELEMENTS_PER_TX, error::invalid_argument(E_INVALID_CONTRIBUTION));
        assert!(session.num_z_posted + num <= session.threshold, error::invalid_argument(E_INVALID_CONTRIBUTION));
        let z = &mut PublicPolynomial[session_addr].z;
        elements.for_each(|e| {
            pq_rq::assert_canonical(&e);
            z.push_back(e);
        });
        session.num_z_posted += num;
        if (session.num_z_posted == session.threshold) {
            session.state_code = STATE__RECIPIENT_ACK;
            session.deal_time_micros = timestamp::now_microseconds();
        };
    }

    // ── Recipient: ACK ───────────────────────────────────────────────────────

    /// ACK = "I fetched ct_k, its digest matched, it decrypted, the Π_LA check against c_k and
    /// z(beta_k) passed, and I durably stored the share". Must only be sent after persisting.
    public entry fun on_share_holder_ack(recipient: &signer, session_addr: address) acquires Session {
        let session = &mut Session[session_addr];
        assert!(session.state_code == STATE__RECIPIENT_ACK, error::invalid_state(E_WRONG_STATE));
        let (found, idx) = session.share_holders.index_of(&address_of(recipient));
        assert!(found, error::permission_denied(E_RECIPIENT_NOT_FOUND));
        assert!(!session.share_holder_acks[idx], error::invalid_state(E_ALREADY_ACKED));
        session.share_holder_acks[idx] = true;
        if (session.share_holder_acks.all(|ack| *ack)) {
            session.state_code = STATE__SUCCESS;
        };
    }

    // ── Dealer: public reveal on complaint ───────────────────────────────────

    /// Reveal part of recipient `recipient_idx`'s opening: elements
    /// [element_start, element_start + elements.length()) of the 50, in order. `salt` (gamma_k)
    /// must be given with the first chunk and be empty afterwards.
    ///
    /// The first reveal call closes the ACK window. It is allowed only after ACK_WINDOW_MICROS
    /// and only if at least n - f recipients ACKed, so at most f openings ever become public
    /// (more would hand an adversary t evaluations of the dealer's polynomial).
    ///
    /// When the last chunk of an opening arrives the chain checks
    ///   1. c_k == SHA3("ACE-PQVSS-v1/commit" || session || k || gamma_k || leaf_0..leaf_49), and
    ///   2. e_49 + sum_{m<49} d_m e_m == z(beta_k) in R_q.
    /// If either fails the dealer is provably faulty and the session moves to FAILED.
    /// When every non-ACKing recipient has a verified reveal, the session succeeds.
    entry fun on_dealer_reveal(
        dealer: &signer,
        session_addr: address,
        recipient_idx: u64,
        element_start: u64,
        salt: vector<u8>,
        elements: vector<vector<u64>>,
    ) acquires Session, PublicPolynomial, SignerStore, RevealStore {
        let session = &mut Session[session_addr];
        assert!(address_of(dealer) == session.dealer, error::permission_denied(E_ONLY_DEALER_CAN_DO_THIS));
        let n = session.share_holders.length();
        if (session.state_code == STATE__RECIPIENT_ACK) {
            assert!(
                timestamp::now_microseconds() - session.deal_time_micros > ACK_WINDOW_MICROS,
                error::invalid_state(E_TOO_EARLY_TO_REVEAL),
            );
            let num_acks = session.share_holder_acks.filter(|ack| *ack).length();
            let f = session.threshold - 1;
            assert!(num_acks + f >= n, error::invalid_state(E_NOT_ENOUGH_ACKS));
            session.state_code = STATE__DEALER_REVEAL;
            let signer_store = &SignerStore[session_addr];
            let object_signer = signer_store.extend_ref.generate_signer_for_extending();
            move_to(&object_signer, RevealStore {
                progress: table::new(),
                elements: table::new(),
                salts: table::new(),
            });
        };
        assert!(session.state_code == STATE__DEALER_REVEAL, error::invalid_state(E_WRONG_STATE));
        assert!(recipient_idx < n, error::invalid_argument(E_RECIPIENT_NOT_FOUND));
        assert!(
            !session.share_holder_acks[recipient_idx] && !session.reveal_verified[recipient_idx],
            error::invalid_argument(E_NOTHING_TO_REVEAL),
        );

        let store = &mut RevealStore[session_addr];
        if (element_start == 0) {
            assert!(!store.progress.contains(recipient_idx), error::invalid_argument(E_INVALID_REVEAL_CHUNK));
            assert!(salt.length() == SALT_BYTES, error::invalid_argument(E_INVALID_REVEAL_CHUNK));
            store.salts.add(recipient_idx, salt);
            store.progress.add(recipient_idx, RevealProgress {
                next_element: 0,
                salt,
                leaves: vector[],
                acc: pq_rq::zero(),
            });
        } else {
            assert!(salt.is_empty(), error::invalid_argument(E_INVALID_REVEAL_CHUNK));
        };
        assert!(store.progress.contains(recipient_idx), error::invalid_argument(E_INVALID_REVEAL_CHUNK));
        let num = elements.length();
        assert!(
            element_start == store.progress.borrow(recipient_idx).next_element && num > 0
                && num <= MAX_ELEMENTS_PER_TX && element_start + num <= OPENING_ELEMENTS,
            error::invalid_argument(E_INVALID_REVEAL_CHUNK),
        );

        let scalars = range(element_start, element_start + num).map(|m| challenge_scalar(&session.challenge_seed, m));
        let leaves = vector[];
        elements.for_each_ref(|e| {
            pq_rq::assert_canonical(e);
            leaves.append(sha3_256(bcs::to_bytes(e)));
        });
        let complete = {
            let progress = store.progress.borrow_mut(recipient_idx);
            progress.leaves.append(leaves);
            pq_rq::mul_acc_chunk(&mut progress.acc, &elements, &scalars);
            progress.next_element = element_start + num;
            progress.next_element == OPENING_ELEMENTS
        };
        let m = element_start;
        elements.for_each(|e| {
            store.elements.add(recipient_idx * OPENING_ELEMENTS + m, e);
            m += 1;
        });
        if (!complete) return;

        // Opening complete: verify it.
        let RevealProgress { next_element: _, salt, leaves, acc } = store.progress.remove(recipient_idx);
        let preimage = DOMAIN_COMMIT;
        preimage.append(bcs::to_bytes(&session_addr));
        preimage.append(bcs::to_bytes(&recipient_idx));
        preimage.append(salt);
        preimage.append(leaves);
        let commitment_ok = sha3_256(preimage) == session.commitments[recipient_idx];
        let relation_ok = commitment_ok
            && acc == pq_rq::eval_at_root(&PublicPolynomial[session_addr].z, recipient_idx);
        if (!relation_ok) {
            session.state_code = STATE__FAILED;
            return;
        };
        session.reveal_verified[recipient_idx] = true;
        let all_covered = range(0, n).all(|k| session.share_holder_acks[*k] || session.reveal_verified[*k]);
        if (all_covered) {
            session.state_code = STATE__SUCCESS;
        };
    }

    // ── Hashing helpers (wire format, see module docs) ───────────────────────

    fun compute_challenge_seed(session_addr: address, commitments: &vector<vector<u8>>): vector<u8> {
        let preimage = DOMAIN_CHALLENGE;
        preimage.append(bcs::to_bytes(&session_addr));
        commitments.for_each_ref(|c| preimage.append(*c));
        sha3_256(preimage)
    }

    /// d_m for element m; d_49 (the r term) is 1.
    fun challenge_scalar(challenge_seed: &vector<u8>, m: u64): u256 {
        if (m == MODULE_RANK) return 1;
        let preimage = *challenge_seed;
        preimage.append(bcs::to_bytes(&m));
        from_bcs::to_u256(sha3_256(preimage))
    }

    // ── Read API ─────────────────────────────────────────────────────────────

    public fun is_session(addr: address): bool {
        exists<Session>(addr)
    }

    public fun completed(session_addr: address): bool acquires Session {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state_code == STATE__SUCCESS
    }

    public fun failed(session_addr: address): bool acquires Session {
        if (!exists<Session>(session_addr)) return false;
        Session[session_addr].state_code == STATE__FAILED
    }

    public fun threshold(session_addr: address): u64 acquires Session {
        Session[session_addr].threshold
    }

    /// Per-recipient ACK flags of a completed session (1 = ACKed, 0 = revealed publicly).
    public fun ack_vec(session_addr: address): vector<u8> acquires Session {
        let session = &Session[session_addr];
        assert!(session.state_code == STATE__SUCCESS, error::invalid_state(E_NOT_COMPLETED));
        session.share_holder_acks.map_ref(|ack| if (*ack) 1 else 0)
    }

    #[view]
    public fun get_session_bcs(session_addr: address): vector<u8> acquires Session {
        bcs::to_bytes(&Session[session_addr])
    }

    #[view]
    /// z coefficient `l` (one R_q element) as posted by the dealer.
    public fun get_z_element(session_addr: address, l: u64): vector<u64> acquires PublicPolynomial {
        PublicPolynomial[session_addr].z[l]
    }

    #[view]
    /// The Π_LA challenge scalars d_0..d_49 (d_49 = 1). Aborts before the dealer commits.
    public fun challenge_scalars(session_addr: address): vector<u256> acquires Session {
        let seed = &Session[session_addr].challenge_seed;
        assert!(!seed.is_empty(), error::invalid_state(E_WRONG_STATE));
        range(0, OPENING_ELEMENTS).map(|m| challenge_scalar(seed, m))
    }

    #[view]
    /// Whether element `element_idx` of recipient `recipient_idx`'s opening was revealed.
    public fun has_revealed_element(session_addr: address, recipient_idx: u64, element_idx: u64): bool acquires RevealStore {
        exists<RevealStore>(session_addr)
            && RevealStore[session_addr].elements.contains(recipient_idx * OPENING_ELEMENTS + element_idx)
    }

    #[view]
    /// A publicly revealed opening element (only verified once `reveal_verified[recipient_idx]`).
    public fun get_revealed_element(session_addr: address, recipient_idx: u64, element_idx: u64): vector<u64> acquires RevealStore {
        *RevealStore[session_addr].elements.borrow(recipient_idx * OPENING_ELEMENTS + element_idx)
    }

    #[view]
    public fun get_revealed_salt(session_addr: address, recipient_idx: u64): vector<u8> acquires RevealStore {
        *RevealStore[session_addr].salts.borrow(recipient_idx)
    }

    // ── Test-only API ────────────────────────────────────────────────────────

    #[test_only]
    public fun commit_for_testing(dealer: &signer, session_addr: address, commitments: vector<vector<u8>>, ct_digests: vector<vector<u8>>) acquires Session {
        on_dealer_commit(dealer, session_addr, commitments, ct_digests);
    }

    #[test_only]
    public fun post_z_for_testing(dealer: &signer, session_addr: address, elements: vector<vector<u64>>) acquires Session, PublicPolynomial {
        on_dealer_post_z(dealer, session_addr, elements);
    }

    #[test_only]
    public fun reveal_for_testing(
        dealer: &signer, session_addr: address, recipient_idx: u64, element_start: u64,
        salt: vector<u8>, elements: vector<vector<u64>>,
    ) acquires Session, PublicPolynomial, SignerStore, RevealStore {
        on_dealer_reveal(dealer, session_addr, recipient_idx, element_start, salt, elements);
    }

    #[test_only]
    /// Commit dummy digests and an all-zero z: enough for flows that never reveal.
    public fun deal_dummy_for_testing(dealer: &signer, session_addr: address) acquires Session, PublicPolynomial {
        let n = Session[session_addr].share_holders.length();
        let t = Session[session_addr].threshold;
        let digests = range(0, n).map(|k| sha3_256(bcs::to_bytes(&k)));
        on_dealer_commit(dealer, session_addr, digests, digests);
        on_dealer_post_z(dealer, session_addr, range(0, t).map(|_| pq_rq::zero()));
    }

    #[test_only]
    /// Dummy deal, then ACKs from every signer in `ackers` that is a share holder.
    public fun deal_and_ack_for_testing(dealer: &signer, session_addr: address, ackers: &vector<signer>) acquires Session, PublicPolynomial {
        deal_dummy_for_testing(dealer, session_addr);
        ackers.for_each_ref(|a| {
            if (Session[session_addr].share_holders.contains(&address_of(a))) {
                on_share_holder_ack(a, session_addr);
            }
        });
    }

    #[test_only]
    public fun dealer_of(session_addr: address): address acquires Session {
        Session[session_addr].dealer
    }

    #[test_only]
    public fun state_code(session_addr: address): u8 acquires Session {
        Session[session_addr].state_code
    }

    #[test_only]
    public fun opening_elements(): u64 { OPENING_ELEMENTS }

    #[test_only]
    public fun module_rank(): u64 { MODULE_RANK }

    #[test_only]
    public fun max_elements_per_tx(): u64 { MAX_ELEMENTS_PER_TX }

    #[test_only]
    /// c_k for a given opening, computed exactly as the chain does on reveal.
    public fun commitment_for_testing(session_addr: address, k: u64, salt: vector<u8>, opening: &vector<vector<u64>>): vector<u8> {
        let preimage = DOMAIN_COMMIT;
        preimage.append(bcs::to_bytes(&session_addr));
        preimage.append(bcs::to_bytes(&k));
        preimage.append(salt);
        opening.for_each_ref(|e| preimage.append(sha3_256(bcs::to_bytes(e))));
        sha3_256(preimage)
    }

    #[test_only]
    public fun state_success(): u8 { STATE__SUCCESS }

    #[test_only]
    public fun state_failed(): u8 { STATE__FAILED }

    #[test_only]
    public fun state_recipient_ack(): u8 { STATE__RECIPIENT_ACK }

    #[test_only]
    public fun state_dealer_reveal(): u8 { STATE__DEALER_REVEAL }
}
