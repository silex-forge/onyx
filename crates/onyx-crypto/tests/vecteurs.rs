//! Vecteurs officiels des primitives (format §4, compensation 1).
//! Sources : RFC 8439 §2.8.2, draft-irtf-cfrg-xchacha-03 §A.3.1,
//! RFC 5869 annexe A, RFC 9106 §5.3. Aucune clé réelle : des vecteurs publics.

// Tests : les paniques sont les échecs, l'arithmétique et l'indexation
// portent sur des données construites ici.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
#![cfg(any(
    feature = "aead",
    feature = "kdf",
    feature = "password",
    feature = "hash"
))]

#[allow(dead_code)]
mod commun;

use commun::hex;

/// XChaCha20-Poly1305 (et ChaCha20-Poly1305 de la RFC 8439).
#[cfg(feature = "aead")]
mod aead_vectors {
    use super::commun::Exact;
    use super::hex;
    use onyx_crypto::{CryptoError, Key32, aead};

    fn nonce_of(bytes: &[u8]) -> aead::Nonce {
        aead::Nonce::random(&mut Exact(bytes.to_vec())).unwrap()
    }

    fn key(s: &str) -> Key32 {
        Key32::from_bytes(hex(s).try_into().unwrap())
    }

    const PLAIN: &str = "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e";
    const AAD: &str = "50515253c0c1c2c3c4c5c6c7";
    const KEY: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";

    #[test]
    fn rfc8439_chacha20poly1305() {
        let nonce: [u8; 12] = hex("070000004041424344454647").try_into().unwrap();
        let sealed = aead::chacha20poly1305_for_vectors(&key(KEY), &nonce, &hex(AAD), &hex(PLAIN));
        let expected = hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116\
         1ae10b594f09e26a7e902ecbd0600691",
        );
        assert_eq!(sealed, expected);
    }

    const XNONCE: &str = "404142434445464748494a4b4c4d4e4f5051525354555657";
    const XSEALED: &str = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49";

    #[test]
    fn xchacha_draft_a31_seal_and_open() {
        let nonce: [u8; 24] = hex(XNONCE).try_into().unwrap();
        let sealed = aead::seal(&key(KEY), nonce_of(&nonce), &hex(AAD), &hex(PLAIN)).unwrap();
        assert_eq!(sealed, hex(XSEALED));
        let opened = aead::open(&key(KEY), &nonce, &hex(AAD), &sealed).unwrap();
        assert_eq!(opened.expose(), hex(PLAIN).as_slice());
    }

    #[test]
    fn xchacha_refuses_any_changed_byte() {
        let nonce: [u8; 24] = hex(XNONCE).try_into().unwrap();
        let sealed = hex(XSEALED);
        let aad = hex(AAD);
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 0x01;
            assert_eq!(
                aead::open(&key(KEY), &nonce, &aad, &bad).err(),
                Some(CryptoError::Authentication),
                "octet {i} du chiffré"
            );
        }
        for i in 0..aad.len() {
            let mut bad = aad.clone();
            bad[i] ^= 0x80;
            assert_eq!(
                aead::open(&key(KEY), &nonce, &bad, &sealed).err(),
                Some(CryptoError::Authentication)
            );
        }
        for i in 0..24 {
            let mut bad = nonce;
            bad[i] ^= 0x02;
            assert_eq!(
                aead::open(&key(KEY), &bad, &aad, &sealed).err(),
                Some(CryptoError::Authentication)
            );
        }
        let mut other = hex(KEY);
        other[31] ^= 1;
        let other = Key32::from_bytes(other.try_into().unwrap());
        assert_eq!(
            aead::open(&other, &nonce, &aad, &sealed).err(),
            Some(CryptoError::Authentication)
        );
    }

    #[test]
    fn xchacha_short_input_is_refused_without_panic() {
        let nonce = [0u8; 24];
        for len in 0..aead::TAG_LEN {
            assert_eq!(
                aead::open(&key(KEY), &nonce, b"", &vec![0u8; len]).err(),
                Some(CryptoError::Authentication)
            );
        }
        // Chiffré vide (seulement l'étiquette) : valide si l'étiquette l'est.
        let sealed = aead::seal(&key(KEY), nonce_of(&nonce), b"aad", b"").unwrap();
        assert_eq!(sealed.len(), aead::TAG_LEN);
        assert!(
            aead::open(&key(KEY), &nonce, b"aad", &sealed)
                .unwrap()
                .expose()
                .is_empty()
        );
    }
}

/// HKDF : SHA-256 par la même crate, SHA-512 par l'enveloppe d'Onyx.
#[cfg(feature = "kdf")]
mod kdf_vectors {
    use super::hex;
    use onyx_crypto::{CryptoError, Domain, hkdf_sha256_for_vectors, hkdf_sha512};

    struct HkdfCase {
        ikm: &'static str,
        salt: &'static str,
        info: &'static str,
        okm: &'static str,
    }

    const RFC5869: [HkdfCase; 3] = [
        HkdfCase {
            ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            salt: "000102030405060708090a0b0c",
            info: "f0f1f2f3f4f5f6f7f8f9",
            okm: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        },
        HkdfCase {
            ikm: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
            salt: "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            info: "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            okm: "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
        },
        HkdfCase {
            ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            salt: "",
            info: "",
            okm: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        },
    ];

    #[test]
    fn rfc5869_through_the_same_crate() {
        for (n, case) in RFC5869.iter().enumerate() {
            let okm = hex(case.okm);
            let mut out = vec![0u8; okm.len()];
            hkdf_sha256_for_vectors(&hex(case.salt), &hex(case.ikm), &hex(case.info), &mut out)
                .unwrap();
            assert_eq!(out, okm, "cas A.{}", n + 1);
        }
    }

    #[test]
    fn hkdf_sha512_parts_equal_concatenation() {
        let d = Domain::new(b"in");
        let a = hkdf_sha512(&d, b"sel", &[b"ab", b"cd"], &[b"f", b"o"]).unwrap();
        let b = hkdf_sha512(&Domain::new(b"info"), b"sel", &[b"abcd"], &[]).unwrap();
        assert_eq!(a.expose(), b.expose());
        let c = hkdf_sha512(&Domain::new(b"infp"), b"sel", &[b"abcd"], &[]).unwrap();
        assert_ne!(a.expose(), c.expose());
    }

    #[test]
    fn hkdf_sha512_context_parts_bounded() {
        let d = Domain::new(b"d");
        let parts: [&[u8]; 8] = [b"x"; 8];
        assert!(hkdf_sha512(&d, b"", &[b"k"], &parts[..7]).is_ok());
        assert_eq!(
            hkdf_sha512(&d, b"", &[b"k"], &parts).err(),
            Some(CryptoError::Length)
        );
    }
}

/// Argon2id et les bornes de ses paramètres.
#[cfg(feature = "password")]
mod password_vectors {
    use super::hex;
    use onyx_crypto::{CryptoError, KdfParams, argon};

    #[test]
    fn rfc9106_argon2id() {
        let mut out = [0u8; 32];
        argon::argon2id_for_vectors(
            32,
            3,
            4,
            &[0x01; 32],
            &[0x02; 16],
            &[0x03; 8],
            &[0x04; 12],
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out.to_vec(),
            hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        );
    }

    #[test]
    fn kdf_params_bounds() {
        use onyx_crypto::argon::{M_KIB_MAX, M_KIB_MIN, P_MAX, P_MIN, T_MAX, T_MIN};
        assert!(KdfParams::new(M_KIB_MIN, T_MIN, P_MIN).is_ok());
        assert!(KdfParams::new(M_KIB_MAX, T_MAX, P_MAX).is_ok());
        for (m, t, p) in [
            (M_KIB_MIN - 1, T_MIN, P_MIN),
            (M_KIB_MAX + 1, T_MIN, P_MIN),
            (M_KIB_MIN, T_MIN - 1, P_MIN),
            (M_KIB_MIN, T_MAX + 1, P_MIN),
            (M_KIB_MIN, T_MIN, P_MIN - 1),
            (M_KIB_MIN, T_MIN, P_MAX + 1),
            (u32::MAX, u32::MAX, u32::MAX),
        ] {
            assert_eq!(KdfParams::new(m, t, p).err(), Some(CryptoError::KdfParams));
        }
        let d = KdfParams::DEFAULT;
        assert_eq!((d.m_kib(), d.t(), d.p()), (262_144, 3, 4));
    }
}

/// SHA-256 et comparaison à temps constant.
#[cfg(feature = "hash")]
mod hash_vectors {
    use super::hex;

    /// FIPS 180-4 (exemples du NIST, « SHA256.pdf ») : message vide, « abc »,
    /// et le message de 448 bits.
    #[test]
    fn fips180_sha256() {
        use onyx_crypto::digest::sha256;
        for (message, expected) in [
            (
                &b""[..],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ] {
            assert_eq!(sha256(message).to_vec(), hex(expected));
        }
    }

    #[test]
    fn ct_eq_is_equality() {
        use onyx_crypto::digest::ct_eq;
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"xbc"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(!ct_eq(b"", b"a"));
    }

    /// SHA-256 en flux : n'importe quel découpage donne l'empreinte d'un seul
    /// tenant ; le million de « a » de FIPS 180-4 (exemples du NIST).
    #[test]
    fn sha256_stream_equals_one_shot() {
        use onyx_crypto::digest::{Sha256Stream, sha256};
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for chunk in [1usize, 3, 63, 64, 65, 1000] {
            let mut s = Sha256Stream::new();
            for part in data.chunks(chunk) {
                s.update(part);
            }
            assert_eq!(s.finalize(), sha256(&data), "morceaux de {chunk}");
        }
        assert_eq!(Sha256Stream::default().finalize(), sha256(b""));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn fips180_sha256_million_a() {
        let mut s = onyx_crypto::digest::Sha256Stream::new();
        for _ in 0..1000 {
            s.update(&[b'a'; 1000]);
        }
        assert_eq!(
            s.finalize().to_vec(),
            hex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")
        );
    }
}
