//! RFC 8439 §2.8.2 (ChaCha20-Poly1305 à nonce de 12 octets),
//! draft-irtf-cfrg-xchacha-03 §A.3.1 (XChaCha20-Poly1305, scellé), RFC 5869
//! annexe A (HKDF-SHA-256), RFC 9106 §5.3 (Argon2id complet), RFC 8032 §7.1
//! (Ed25519 nu, TEST 1 à 3), par les primitives nues.

#[cfg(feature = "aead")]
mod aead {
    use super::super::hex;
    use crate::Key32;
    use crate::aead::{chacha20poly1305_for_vectors, seal_for_vectors};

    fn key(s: &str) -> Key32 {
        Key32::from_bytes(hex(s).try_into().unwrap())
    }

    const PLAIN: &str = "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e";
    const AAD: &str = "50515253c0c1c2c3c4c5c6c7";
    const KEY: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";

    #[test]
    fn rfc8439_chacha20poly1305() {
        let nonce: [u8; 12] = hex("070000004041424344454647").try_into().unwrap();
        let sealed =
            chacha20poly1305_for_vectors(&key(KEY), &nonce, &hex(AAD), &hex(PLAIN)).unwrap();
        let expected = hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116\
         1ae10b594f09e26a7e902ecbd0600691",
        );
        assert_eq!(sealed, expected);
    }

    /// draft-irtf-cfrg-xchacha-03, §A.3.1 : `seal` sous le nonce du vecteur
    /// (l'ouverture du même vecteur est rejouée par l'interface publique,
    /// `tests/vecteurs.rs`).
    #[test]
    fn xchacha_draft_a31_seal() {
        let nonce: [u8; 24] = hex("404142434445464748494a4b4c4d4e4f5051525354555657")
            .try_into()
            .unwrap();
        let sealed = seal_for_vectors(&key(KEY), &nonce, &hex(AAD), &hex(PLAIN)).unwrap();
        let expected = hex(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
             731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
             2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
             21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49",
        );
        assert_eq!(sealed, expected);
    }
}

#[cfg(feature = "kdf")]
mod kdf {
    use super::super::hex;
    use super::super::prelude::*;
    use crate::kdf::hkdf_sha256_for_vectors;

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
}

#[cfg(feature = "password")]
mod password {
    use super::super::hex;
    use crate::argon;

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
}

#[cfg(feature = "sign")]
mod sign {
    use super::super::hex;
    use crate::Domain;
    use crate::sign::{PublicKey, Signature, SigningKey, verify};
    use crate::sign::{ed25519_sign_for_vectors, ed25519_verify_for_vectors};
    use crate::{CryptoError, Key32};

    const RFC8032: [(&str, &str, &[u8], &str); 3] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            b"",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            &[0x72],
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            &[0xaf, 0x82],
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    fn arr<const N: usize>(s: &str) -> [u8; N] {
        hex(s).try_into().unwrap()
    }

    #[test]
    fn rfc8032_sign_and_verify_raw() {
        for (n, (seed, public, msg, sig)) in RFC8032.iter().enumerate() {
            let key = SigningKey::from_seed(&Key32::from_bytes(arr(seed)));
            assert_eq!(
                key.public_key().ed25519(),
                arr::<32>(public),
                "TEST {}",
                n + 1
            );
            let expected = Signature::from_ed25519(arr(sig));
            assert_eq!(ed25519_sign_for_vectors(&key, msg), expected);
            let public = PublicKey::from_ed25519(&arr(public)).unwrap();
            assert_eq!(ed25519_verify_for_vectors(&public, msg, &expected), Ok(()));
        }
    }

    /// Une signature nue ne vaut pas sous un domaine, et inversement.
    #[test]
    fn raw_and_domain_signatures_do_not_mix() {
        const D: Domain = Domain::new(b"onyx.test.signature.v1");
        let key = SigningKey::from_seed(&Key32::from_bytes([7; 32]));
        let public = key.public_key();
        let raw = ed25519_sign_for_vectors(&key, b"message de test");
        assert_eq!(
            verify(&public, &D, b"message de test", &raw),
            Err(CryptoError::Signature)
        );
        let framed = key.sign(&D, b"message de test");
        assert_eq!(
            ed25519_verify_for_vectors(&public, b"message de test", &framed),
            Err(CryptoError::Signature)
        );
    }
}
