// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

/// PKE scheme 2: X-Wing hybrid KEM + HKDF-SHA256 + ChaCha20-Poly1305 (KEM-DEM).
///   KEM:  X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 + X25519, SHA3-256 combiner
///   KDF:  HKDF-SHA256(salt = "", ikm = ss, info = "ACE/PKE/XWING-HKDF-SHA256-CHACHA20POLY1305/v1", L = 44)
///   AEAD: ChaCha20-Poly1305 with caller-supplied associated data
///
/// Wire-compatible with `ts-sdk/src/pke/xwing.ts` and
/// `worker-components/vss-common/src/pke_xwing.rs`.
///
/// Move performs no X-Wing math: encryption and decryption happen off-chain. This module
/// only provides typed BCS wrappers plus length checks, so on-chain code can store and pass
/// the bytes around without losing structure. Mirrors `ace::pke_hpke_x25519_chacha20poly1305`.
/// The ML-KEM-768 encapsulation-key modulus check (FIPS 203 §7.2) is done off-chain by every
/// encryptor (Rust and TS reject such keys); Move checks lengths only.
module ace::pke_xwing {
    use aptos_std::bcs_stream::{Self, BCSStream};

    // ── Error codes ──────────────────────────────────────────────────────────

    const EINVALID_ENC_KEY: u64 = 1;
    const EINVALID_CIPHERTEXT: u64 = 2;
    const ETRAILING_BYTES: u64 = 3;

    // ── Constants ────────────────────────────────────────────────────────────

    /// X-Wing encapsulation key: ML-KEM-768 pk (1184) || X25519 pk (32).
    const XWING_ENC_KEY_BYTES: u64 = 1216;
    /// X-Wing ciphertext: ML-KEM-768 ct (1088) || X25519 ephemeral pk (32).
    const XWING_KEM_CT_BYTES: u64 = 1120;
    /// Poly1305 authentication tag length appended by the AEAD.
    const AEAD_TAG_BYTES: u64 = 16;

    // ── Types ────────────────────────────────────────────────────────────────

    /// Encryption key wraps the raw 1216-byte X-Wing encapsulation key.
    /// Wire (no scheme prefix): [ULEB128(1216)=0xc009] [1216B pk]
    struct EncryptionKey has copy, drop, store {
        pk: vector<u8>,
    }

    /// Ciphertext: 1120-byte X-Wing ciphertext + AEAD ciphertext (which already includes the
    /// trailing 16-byte Poly1305 tag).
    /// Wire (no scheme prefix): [ULEB128(1120)=0xe008] [1120B kem_ct] [ULEB128(len)] [len B aead_ct]
    struct Ciphertext has copy, drop, store {
        kem_ct: vector<u8>,
        aead_ct: vector<u8>,
    }

    // ── Internal helpers ─────────────────────────────────────────────────────

    fun deserialize_bytes_field(stream: &mut BCSStream): vector<u8> {
        bcs_stream::deserialize_vector(stream, |s| bcs_stream::deserialize_u8(s))
    }

    // ── EncryptionKey public API ──────────────────────────────────────────────

    /// Parse an `EncryptionKey` from a BCS stream (no leading scheme byte).
    public fun deserialize_enc_key(stream: &mut BCSStream): EncryptionKey {
        let pk = deserialize_bytes_field(stream);
        assert!(pk.length() == XWING_ENC_KEY_BYTES, EINVALID_ENC_KEY);
        EncryptionKey { pk }
    }

    /// Parse an `EncryptionKey` from standalone bytes (no leading scheme byte).
    public fun enc_key_from_bytes(data: vector<u8>): EncryptionKey {
        let stream = bcs_stream::new(data);
        let ek = deserialize_enc_key(&mut stream);
        assert!(!bcs_stream::has_remaining(&mut stream), ETRAILING_BYTES);
        ek
    }

    /// Destructure an `EncryptionKey` into its raw 1216-byte X-Wing public key.
    public fun unpack_enc_key(ek: EncryptionKey): vector<u8> {
        let EncryptionKey { pk } = ek;
        pk
    }

    // ── Ciphertext public API ─────────────────────────────────────────────────

    /// Parse a `Ciphertext` from a BCS stream (no leading scheme byte).
    public fun deserialize_ciphertext(stream: &mut BCSStream): Ciphertext {
        let kem_ct = deserialize_bytes_field(stream);
        assert!(kem_ct.length() == XWING_KEM_CT_BYTES, EINVALID_CIPHERTEXT);
        let aead_ct = deserialize_bytes_field(stream);
        assert!(aead_ct.length() >= AEAD_TAG_BYTES, EINVALID_CIPHERTEXT);
        Ciphertext { kem_ct, aead_ct }
    }

    /// Parse a `Ciphertext` from standalone bytes (no leading scheme byte).
    public fun ciphertext_from_bytes(data: vector<u8>): Ciphertext {
        let stream = bcs_stream::new(data);
        let ct = deserialize_ciphertext(&mut stream);
        assert!(!bcs_stream::has_remaining(&mut stream), ETRAILING_BYTES);
        ct
    }

    /// Destructure a `Ciphertext` into `(kem_ct, aead_ct)`.
    public fun unpack_ciphertext(ct: Ciphertext): (vector<u8>, vector<u8>) {
        let Ciphertext { kem_ct, aead_ct } = ct;
        (kem_ct, aead_ct)
    }

    // ── Tests ─────────────────────────────────────────────────────────────────
    //
    // Golden bytes from test-fixtures/xwing-pke-cross-impl.json (produced by Rust, re-derived
    // byte-for-byte by TS).

    #[test_only]
    /// `encryption_key_inner_hex` (1218 bytes).
    const GOLDEN_ENC_KEY_INNER: vector<u8> = x"c0096f54098a0a0e641146614b6960ba60d8603d62f447f9ab499b47bd6906cc40b061d8634a3e88906f284958e7441ca6c725cbb97095b7671a462b6681c9e6580bbc8d60b149fa60261043afbba52f205a6028384851596adf371abea98d3347383d2bb673438f6783612bf87014f7b91a89740265345df679340473d1c4c176886e5e29b8f058bb7c735316686cff5c3beb8c261cb00970a69c1afcc54b94cb86e1ce63ba636e395ca45101e21c7bd04c313ea19af24141efd2ad44416a25ba4f65910ef7d8809c3093f04aaf00e3cd96e35c4aa3c802c18ad6f39da4b4b8d98c8bd7902d83a07ba45396674a60243cab93e80fd9b1c8777376a9cc0d6fa115e2639380b9c6be7848bd13588c64703a0535d19a0f81633a976a0a105b66ee285d0fd255e82c0331925f4383b6efc761ef6099235a0b98726358aa9d01b8b896519f921474bb7c14bb22252b5c2f10d41246c9b23e7644849367f541a15f63bc928a39bb7bc73f07b665c496bb6558c8f45489a72ec4bacd34e9c594c33871b723f03495e88b4391ab26e43043deb6117b3919e45c4c1b16ab28e47ddd723663854766192fc1806ca70abb786cbdb30932e68c8a370bcfb07983a012c3266b93efa62657f4b838374cb0bb95e0ec06541b0765d99cf153bc6b96135ca780a55b3647789e31915e46283cf9c7bb6e8453fb6682105141f1dc0d00d85eed703b6c6c961f79c845276b4248949c06782e513eb2991b95d96042e38cbeda352449b2b5084ebda5226a6206400789130a3096449848b629feea4a2c2a743c4a0ddc9cb3f3d676fc563731b26c4a1a66dc8459170056d57697f1443b81a9a34412bb7bf05f3327575a5911dd301d6053867f3c3080711f1bf11587b0bb2984276b2685e7756210e4b3f8955384231e558c6f510c91e0fc56b5d1885ff2949e95a46bc1bee1fa71f5027e10c443b0e91d0fd7440f467a27221212e88f5c6ba64296cae0d207bfc60f88c7cfb5c45aa1839d18cb37c45843e5426a4a90c802b6428f953c359c4ac0603452fac0b7361e2fd35dcc885a92145d4fca0158f1b7d70b4bcd118e4a2a4154438df310c44a9a1b99ea415907267a88b0624241579c1722f46ed61c2e3eca545c9970517175399b800db25da39593d06490d7142c00e88d2db047e9898bdb7acb7ed907f6e30416cc0de54a242c0a2126302f5d54c85bc66ac2f83c797945b5067caa42bd2e0c19ca97506e507ab0a5c9f5633708499c19f24aec513bd3903a5d73b6ec4991f7c72eb991c1c37889805cb1ea38a0cc02176b27c58d638ce5a32668457cf9b9be027ca0214057971725d54102e8996716eb2ad823453b605b855370b1b21b3932cded4160aa9973c7ebae5ac4764d94cf7cc9506f077bad73012dbb4ac8140a38746412eb33c9514596205f707635862217d9b60918c6268d9344915b847a2476c1a270f154a5c84234165acfc869398702cea9e9a07e7b0e99ea9bdcb7841fe9c0fa25c8338092561a3edddc7001f478ad65781a6024aad165d9b6979adac448a4462f564685527f762434fe9a425a84437b457392eca80c913506151e3a13239f342fca7655b6eaae845a221ceb3e67f5639c6193f6fdeef57e399b808b7f3aa2b5740aaded90163dc5d775c9faf7f1fbd075dab344e9d7d146647281fbba7b3c56cafd5833b7a930ec4206e7c3a6d7764fe81d7a";

    #[test_only]
    /// `derand_cases[0].ciphertext_inner_hex`: empty plaintext (1139 bytes).
    const GOLDEN_CT_EMPTY_INNER: vector<u8> = x"e0080e6129a535b915aa7b4ce71bc7dbd679a2d6b741c53c881ed85bc76631775fd5633bf71c65cdaead271fe07aada824d3f8a8578f6de9cc65dc74f5da6e9c4d0fb22745e0a588b24159ee433d7f0b47771617f8479c45ce0042518d5b719811b22907214b053eba270dfe14b9492f1be612a3842b09139bca5bfd510aa136d61772e556559802b3e004289bb4cff2273863ea8feda33671f001406e93d5838f0d4c3b0e63edab9fcdc5007cb8bfb077998cecf3c44b5cda34056b134e563d55897f83fc1dee3a291fbe85a481041d0bc43b391e580231a73b51d8158648aa92116dad4ac11af3f44fa4a8357691d98ab6c228d9ec67b8c2e47df9be818e2fbf1dbc9f38aa478e110c48a3d84be89985efffb7831a0af375de5725b439caf234ee84b963ad81972613ce75ee3b50bdf8408f7e0251b04e5ed0430e919f3ca9797aa86ba652ed0c1dc7e6df560d62afcaf0314fad7fac4ebc2e4fa677a052139684e59c48bee7ecb91f0dada1059934e635bc103e7702d9c9a9bebb176f082165e5c2c665dc8747378d3bef509ec31f97502eb6246b3c2018175139ed8485f33922788cc758499d386bc39dd14b02a0283d802cbb643e4b878e68999c3801fec644da6b09dd170e70b517323d605612ca2e48f96de47f5ff988c12835effc8fb2767556c5d7b937df9f42a1411edbfd5331a4a2e18ce206193c62d5599e097ba5da2d28e067f9ac6edc03037ce90ff568b06fd78c109aea112cd5207ac96f7b9b419cd3fa86669b03c745c396bcb1c97aa6f6e78a7ec1237cd65893fb57842099a07dfe498a1d19b08aebb129a55bf8688214b50b82c57628b9d82a186eaa17029681661fdea588de6e4409d46c1f6cd6d019d9134b2384eab7f4e1ade1c7276c4332be021edec30b4fb90d281232f34858919cc991dff1a14487516415e612775fef5289d7e36bcc3446b1842608c8aab2130b65dc052fcbdc5192a1e539cf043fd6862784a82341073f78e76757b5f523825f0099489774bc54fba2148f78b7085f78966328a721aa9f24cd293e0b0b14f4fe01e03a3c45e261413a045ae83aeb3d4a9055730a9b245a7a7d5c3d074f58a399876fa6c01ea3067d1fe5c04d9931d80827d54781c293cf31e79a2c6d0831a2a707fba78d2173b62fa3becf2b07d95452f809dd0a0020f6784eedaca151a81dd48a8604350b0d2dc52ed8d54ea8f26a44963596cd505220116549ae40976912e202f4ce4f27357b09b98caab7632f6b7b214789bf0b38c6df649391f4e0537c744c25ce786c3075cfd8e6c3e64bae001528ded8ebcddd99a7f0809a77ef95ac8c0ed4254ff590a58c54014c994755a14742c0cafa6323056d84b76a9156eaf7c97d13a816dab0e5cd777452bf3e3f067ecdee8fcd58d223c5f9c2ab88b466e63c6820e5403644cdbf7d41dcdb8de8ae888ae9877ca6a60c534bdc2f2dd120f661fd2cc0642c44e021b8067cdcf99e56a2a3018e31b6775300639065ecb77b14b30c7796eef25125edc9b6cce2c52edc2cca31e8e43bbd91dff7e475cca3347eb478107d5bd765aba4ae4a30c35d441078a092d2ab538319c872706d14dec0fb";

    #[test_only]
    /// `derand_cases[2].ciphertext_inner_hex`: 300-byte plaintext, 2-byte ULEB128 length (1440 bytes).
    const GOLDEN_CT_300_INNER: vector<u8> = x"e00836e9ed601405210c152bfe837f6983d962ca066ece7b2c51f9abce78b96da0a9116c88331a3c2d286137855f311db819cf65045e66d11be75605f670b84d11f829d84cd740e6ab9fd7a16ba91f37ead022ec788023dec777e9c5194a903a751803b4cfd45f7c43b4f20055863cd882c3c59f60ed5c56bab7aebe765d2191c90f915cc686a85ff9c96415e3b7e32cc62ec9589994c46d088132201c40db07aca0f0d505c3893dd9748555b540c9cf42ac0a14ac8d0de7c2ecd6f41190e77f8c166a8921d6526fbdff419df4674bbc95c9a8901dec611cb6988df1d288ec81667d12648a54c13cdf796e85ced31adb58a1dd00d2366cce42bc8e875b97440b11c3d5ce74f8d4646a1350f91d8521f8153774810ef593205e29ad243a7d852037ed1f88933c4581ac683b4a8431a92ff4733215821dd2beeae21f60dc6685bdaf505fa38701e51089aa2a1fb637cdb4585ea4c4de0da4a6fe13b86697a1dafa880e5795e9bdf4537b5556d7b3eea9607513411259b08a7fc0ffed781b969641ba936e334eedc1f0238a15eeea6a0a29c188b45ea54b6d88eb93612c381825ed75060b1a559871e944e8a8e34f5dabc5834adfde2f149f6e3ad4d67e8b601e01f25e8fa3550457714d36ae00695fcf4c5420f2de9bfba2723bd3a6d6fdab98b2b54e7b12782a628526dda1fae916a5027b75a1a605dc5e3475bb6efe1f55cb056e3c445585f0c5348ed9f74cbc7d37c0e396303bafef6b50f7470f71868f4542abe51b71ae29915e0dedec487f68a483bae8a5bcc9db1bd828d0f6c44bbf282dac1dededf5a0aa16ad9e9fad2547dcee9dace18731245888464e85516eb393c32e094675212cb60e32c3253f8e7e4a3ff6d10eb7b7a3ee8a86385dfa32646338240c0c90d6d2aec89ad3aa6011028f6aa3524f2069331ff354497d4f37a4ba7b8a861dde778c4af4d4449c3154009510910251880b72df15871666d4e74b9a7910cd837b00339d676a9e57d5946a180f7ceff2becc062fd560a44dbba558b4972160b59efbdb88dc161bb35a3c38f8df29b56307e96cd8b6b118791655e161e234b0edad645cbed170303a77984144b86f12d02bb5d350fde701120f392420ed422c30b22ddd2e42ca2b31ede3a397f01f820598d29b2460f3db31b27cb7326bdb9fa5440e52d67ecdeb2e1c768f7bc32e808d84b4b179b41c321e3ce324295b1888f87fc9f17451809862675c22587d9a136730438c2a942b682c835b8332340c7ef15f28b919dfd5db679c006e67b5ac69a9dfa66eb0b8a48959a56c27c729a95ab7e8657bbad22a91ee22b6c3af3d5f36583e2e0b53091c309fe3083af7b1f971b8d2a10e501982ed69c73c4d20b97afa4740cfeeeb9724fc26ca3b907ad8c7ca84b819d5591150229f8a1c2860432ce475757b33a3c110cdcdd751a974c7ef929efdedcbf8946b7db784c93169cffcd24365b0b8f158f96fad81bc0635b5284499a7081a2b379d5100edd68c2d41a0d55d13b471392a0aa392ae7fe43c437cfeb11bca011da36c403aa2085127cb46a246059ba1266e9d632f151b316fdd8205bc02d73dd94e6524dfc142e557adcc7216cca2e728558feb4b90bfab3b264bb2d2db41b611b0a2dbaf664b977420e2898bdc191cebb894ea74f3b4f0872cb240a37c8b02a9b0e3d09aee88ef57efcec2ab138c6128c55859cc8fdf880964a4d07227ea05a7081763a19557bccbfd4158156e974dead062f108a2c4896d0b974b9e9e787c002863542bf5eb815b1dba296d04608848b1d0aa85d7d677486e6084e4cdb380cd29e5be27b99c18e6febf52b9074f0f386b78b4a821117e912f5582447bc54a499f16c5c15be4797abf24520694463ad0c00181095eb6478b97d350df1b64fd49f8ea4f9ebe4fb82bddf06ab662fa5fe7c59f777d905a569bd2819a3131bb8922f6a70947dce117a579fa50a8c868ec693d4c4439289c60672baf9e8cbcb1fcae8a0baebf9ce492248ecc3dc76abcafe4966abdb061a0acd98b";

    #[test_only]
    public fun golden_enc_key_inner(): vector<u8> { GOLDEN_ENC_KEY_INNER }

    #[test_only]
    public fun golden_ct_empty_inner(): vector<u8> { GOLDEN_CT_EMPTY_INNER }

    #[test_only]
    fun build_ciphertext_bytes(kem_len: u64, aead_len: u64): vector<u8> {
        // ULEB128 of kem_len (assumed 128 <= kem_len < 16384) and aead_len (< 128).
        let out = vector[];
        out.push_back(((kem_len & 0x7f) | 0x80) as u8);
        out.push_back((kem_len >> 7) as u8);
        let i = 0;
        while (i < kem_len) { out.push_back((i % 256) as u8); i = i + 1; };
        out.push_back(aead_len as u8);
        let j = 0;
        while (j < aead_len) { out.push_back(((j % 256) as u8) ^ 0xa5); j = j + 1; };
        out
    }

    #[test]
    fun test_enc_key_golden() {
        let bytes = GOLDEN_ENC_KEY_INNER;
        assert!(bytes.length() == 2 + 1216, 100);
        assert!(bytes[0] == 0xc0 && bytes[1] == 0x09, 101);
        let pk = unpack_enc_key(enc_key_from_bytes(bytes));
        assert!(pk.length() == 1216, 102);
    }

    #[test]
    #[expected_failure(abort_code = ETRAILING_BYTES)]
    fun test_enc_key_trailing_bytes_rejected() {
        let bytes = GOLDEN_ENC_KEY_INNER;
        bytes.push_back(0x00);
        enc_key_from_bytes(bytes);
    }

    #[test]
    #[expected_failure(abort_code = EINVALID_ENC_KEY)]
    fun test_enc_key_wrong_length_rejected() {
        // 32-byte key (an HPKE-sized key) must not parse as X-Wing.
        let bytes = vector[32u8];
        let i = 0;
        while (i < 32) { bytes.push_back(i as u8); i = i + 1; };
        enc_key_from_bytes(bytes);
    }

    #[test]
    fun test_ciphertext_golden_empty_plaintext() {
        let bytes = GOLDEN_CT_EMPTY_INNER;
        assert!(bytes.length() == 2 + 1120 + 1 + 16, 200);
        let (kem_ct, aead_ct) = unpack_ciphertext(ciphertext_from_bytes(bytes));
        assert!(kem_ct.length() == 1120, 201);
        assert!(aead_ct.length() == 16, 202);
    }

    #[test]
    fun test_ciphertext_golden_long_plaintext() {
        let (kem_ct, aead_ct) = unpack_ciphertext(ciphertext_from_bytes(GOLDEN_CT_300_INNER));
        assert!(kem_ct.length() == 1120, 300);
        assert!(aead_ct.length() == 300 + 16, 301);
    }

    #[test]
    #[expected_failure(abort_code = ETRAILING_BYTES)]
    fun test_ciphertext_trailing_bytes_rejected() {
        let bytes = GOLDEN_CT_EMPTY_INNER;
        bytes.push_back(0x00);
        ciphertext_from_bytes(bytes);
    }

    #[test]
    #[expected_failure(abort_code = EINVALID_CIPHERTEXT)]
    fun test_ciphertext_short_aead_rejected() {
        ciphertext_from_bytes(build_ciphertext_bytes(1120, 15));
    }

    #[test]
    #[expected_failure(abort_code = EINVALID_CIPHERTEXT)]
    fun test_ciphertext_wrong_kem_length_rejected() {
        ciphertext_from_bytes(build_ciphertext_bytes(1119, 16));
    }

    #[test]
    fun test_ciphertext_minimum_synthetic() {
        let (kem_ct, aead_ct) = unpack_ciphertext(ciphertext_from_bytes(build_ciphertext_bytes(1120, 16)));
        assert!(kem_ct.length() == 1120, 400);
        assert!(aead_ct.length() == 16, 401);
    }
}
