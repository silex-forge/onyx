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

#[cfg(feature = "tls")]
mod tls {
    use super::super::hex;
    use super::super::prelude::*;
    use crate::CryptoError;
    use crate::tls::kx::X25519Secret;

    fn secret(s: &str) -> X25519Secret {
        X25519Secret::from_bytes_for_vectors(hex(s).try_into().unwrap())
    }

    /// RFC 7748 §5.2, les deux vecteurs d'une multiplication.
    #[test]
    fn rfc7748_scalar_multiplication() {
        for (scalar, u, out) in [
            (
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            ),
            (
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            ),
        ] {
            let shared = secret(scalar).agree(&hex(u)).unwrap();
            assert_eq!(shared.expose().as_slice(), hex(out));
        }
    }

    /// RFC 7748 §6.1 : clés publiques d'Alice et de Bob, et leur secret
    /// commun, calculé des deux côtés.
    #[test]
    fn rfc7748_diffie_hellman() {
        let alice = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
        let bob = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
        let alice_public = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_public = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let k = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(secret(alice).public_key().as_slice(), alice_public);
        assert_eq!(secret(bob).public_key().as_slice(), bob_public);
        assert_eq!(
            secret(alice)
                .agree(&bob_public)
                .unwrap()
                .expose()
                .as_slice(),
            k
        );
        assert_eq!(
            secret(bob)
                .agree(&alice_public)
                .unwrap()
                .expose()
                .as_slice(),
            k
        );
    }

    /// RFC 8448 §3 : clés éphémères du client et du serveur, secret
    /// (EC)DHE de la poignée de main.
    #[test]
    fn rfc8448_ecdhe() {
        let client = "49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005";
        let server = "b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e";
        let client_public = hex("99381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c");
        let server_public = hex("c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f");
        let ikm = hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        assert_eq!(secret(client).public_key().as_slice(), client_public);
        assert_eq!(secret(server).public_key().as_slice(), server_public);
        assert_eq!(
            secret(client)
                .agree(&server_public)
                .unwrap()
                .expose()
                .as_slice(),
            ikm
        );
        assert_eq!(
            secret(server)
                .agree(&client_public)
                .unwrap()
                .expose()
                .as_slice(),
            ikm
        );
    }

    /// Clé publique de mauvaise longueur : `InvalidKey`, sans calcul.
    #[test]
    fn peer_key_of_wrong_length_refused() {
        let s = "49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005";
        for len in [0, 31, 33, 64] {
            assert_eq!(
                secret(s).agree(&vec![9u8; len]).err(),
                Some(CryptoError::InvalidKey)
            );
        }
    }
}
