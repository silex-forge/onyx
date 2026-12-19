//! Vecteurs officiels des primitives (format §4, compensation 1).
//! Sources : draft-irtf-cfrg-xchacha-03 §A.3.1 (ouverture), FIPS 180-4 ; les
//! vecteurs qui exigent une primitive nue ou un nonce choisi (scellement du
//! brouillon XChaCha, RFC 8439, 5869, 9106, 8032, Wycheproof) sont rejoués
//! dans la crate (`src/vecteurs/`). Aucune clé réelle : des vecteurs publics.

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

#[cfg(any(feature = "aead", feature = "hash"))]
use commun::hex;

/// XChaCha20-Poly1305 (et ChaCha20-Poly1305 de la RFC 8439).
#[cfg(feature = "aead")]
mod aead_vectors {
    use super::hex;
    use onyx_crypto::{CryptoError, EntropySource, Generator, Key32, RandomError, aead};

    /// Compteur : source de test seulement.
    struct Counter(u8);
    impl EntropySource for Counter {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            for b in out {
                self.0 = self.0.wrapping_add(1);
                *b = self.0;
            }
            Ok(())
        }
    }

    fn key(s: &str) -> Key32 {
        Key32::from_bytes(hex(s).try_into().unwrap())
    }

    const PLAIN: &str = "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e";
    const AAD: &str = "50515253c0c1c2c3c4c5c6c7";
    const KEY: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";

    const XNONCE: &str = "404142434445464748494a4b4c4d4e4f5051525354555657";
    const XSEALED: &str = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49";

    #[test]
    fn xchacha_draft_a31_open() {
        let nonce: [u8; 24] = hex(XNONCE).try_into().unwrap();
        let sealed = hex(XSEALED);
        let opened = aead::open(&key(KEY), &nonce, &hex(AAD), &sealed).unwrap();
        assert_eq!(opened.expose(), hex(PLAIN).as_slice());
    }

    /// Pas des octets modifiés sous Miri.
    const MIRI_BYTE_STRIDE: usize = if cfg!(miri) { 5 } else { 1 };

    #[test]
    fn xchacha_refuses_any_changed_byte() {
        let nonce: [u8; 24] = hex(XNONCE).try_into().unwrap();
        let sealed = hex(XSEALED);
        let aad = hex(AAD);
        // Sous Miri, un octet sur `MIRI_BYTE_STRIDE` du chiffré, de l'AAD et
        // du nonce (premier et dernier compris) ; tous hors Miri.
        let every = |len: usize| {
            (0..len)
                .step_by(MIRI_BYTE_STRIDE)
                .chain(std::iter::once(len - 1))
        };
        for i in every(sealed.len()) {
            let mut bad = sealed.clone();
            bad[i] ^= 0x01;
            assert_eq!(
                aead::open(&key(KEY), &nonce, &aad, &bad).err(),
                Some(CryptoError::Authentication),
                "octet {i} du chiffré"
            );
        }
        for i in every(aad.len()) {
            let mut bad = aad.clone();
            bad[i] ^= 0x80;
            assert_eq!(
                aead::open(&key(KEY), &nonce, &bad, &sealed).err(),
                Some(CryptoError::Authentication)
            );
        }
        for i in every(24) {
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
        let nonce: [u8; 24] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        for len in 0..aead::TAG_LEN {
            assert_eq!(
                aead::open(&key(KEY), &nonce, b"", &vec![0u8; len]).err(),
                Some(CryptoError::Authentication)
            );
        }
        // Chiffré vide (seulement l'étiquette) : valide si l'étiquette l'est.
        let mut rng = Generator::new(Counter(0)).unwrap();
        let fresh = aead::Nonce::random(&mut rng).unwrap();
        let nonce = *fresh.bytes();
        let sealed = aead::seal(&key(KEY), fresh, b"aad", b"").unwrap();
        assert_eq!(sealed.len(), aead::TAG_LEN);
        assert!(
            aead::open(&key(KEY), &nonce, b"aad", &sealed)
                .unwrap()
                .expose()
                .is_empty()
        );
    }
}

/// HKDF-SHA-512 d'Onyx : encadrement des morceaux, injectivité, bornes.
#[cfg(feature = "kdf")]
mod kdf_vectors {
    use onyx_crypto::{CryptoError, Domain, hkdf_sha512};

    const SALT: &[u8] = b"uuid-du-coffre-de-test";
    const IKM: &[u8] = b"cle maitresse de test, 32 octets";

    /// Référence écrite autrement (crate `hkdf` nue) : IKM =
    /// `Σ LE64(|mᵢ|) ‖ mᵢ`, `info` = `LE64(|étiquette|) ‖ étiquette ‖
    /// Σ LE64(|cᵢ|) ‖ cᵢ` (conception N8).
    fn reference(label: &[u8], salt: &[u8], ikm: &[&[u8]], context: &[&[u8]]) -> [u8; 32] {
        let frame = |parts: &[&[u8]]| -> Vec<u8> {
            let mut out = Vec::new();
            for p in parts {
                out.extend_from_slice(&(p.len() as u64).to_le_bytes());
                out.extend_from_slice(p);
            }
            out
        };
        let mut info = vec![label, salt];
        info.extend_from_slice(context);
        let mut out = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha512>::new(Some(salt), &frame(ikm))
            .expand(&frame(&info), &mut out)
            .unwrap();
        out
    }

    #[test]
    fn hkdf_sha512_is_framed_hkdf() {
        const EMPTY: [&[u8]; 7] = [b""; 7];
        type Case = (
            &'static [u8],
            &'static [&'static [u8]],
            &'static [&'static [u8]],
        );
        const ONE_BYTE: [&[u8]; 7] = [b"", b"", b"", b"\0", b"", b"", b""];
        let cases: [Case; 4] = [
            (b"d", &[b"k"], &[]),
            (b"onyx.test.v1", &[IKM, b"r"], &[b"x", b"", b"yz"]),
            (b"l", &[b"\0"], &[]),
            (b"l", &ONE_BYTE, &EMPTY),
        ];
        for (label, ikm, context) in cases {
            let d = Domain::try_new(label).unwrap();
            for salt in [SALT, b"", b"\0", &[0x5a; 200]] {
                let k = hkdf_sha512(&d, salt, ikm, context).unwrap();
                assert_eq!(*k.expose(), reference(label, salt, ikm, context));
            }
        }
    }

    /// Relecture N-1 (preuve `n1` retournée) : le sel est encadré. Avant
    /// 0.11.0, chacune de ces familles de sels donnait **une seule** clé,
    /// parce que HMAC complète de zéros une clé courte et remplace par son
    /// empreinte une clé plus longue qu'un bloc.
    #[test]
    fn regression_n1_two_salts_two_keys() {
        use sha2::Digest as _;
        const D: Domain = Domain::new(b"onyx.preuve.sel.v1");
        let long = [0x5au8; 200];
        let digest = sha2::Sha512::digest(long);
        let families: [&[&[u8]]; 3] = [
            &[b"sel", b"sel\0", b"sel\0\0\0\0\0\0\0\0"],
            &[b"", &[0; 16], &[0; 128]],
            &[&long, digest.as_slice()],
        ];
        for salts in families {
            let keys: Vec<[u8; 32]> = salts
                .iter()
                .map(|salt| *hkdf_sha512(&D, salt, &[IKM], &[]).unwrap().expose())
                .collect();
            for (i, a) in keys.iter().enumerate() {
                for b in keys.iter().skip(i + 1) {
                    assert_ne!(a, b, "deux sels de {salts:x?} donnent la même clé");
                }
            }
        }
        // Le sel ne se confond pas non plus avec un morceau de contexte.
        let a = hkdf_sha512(&D, b"sel", &[IKM], &[b"x"]).unwrap();
        let b = hkdf_sha512(&D, b"", &[IKM], &[b"sel", b"x"]).unwrap();
        assert_ne!(a.expose(), b.expose());
    }

    /// Relecture N-2 (preuve `n2` retournée) : une matière d'entrée sans
    /// aucun octet est refusée ; avant 0.11.0 elle rendait une clé qui ne
    /// dépendait d'aucun secret.
    #[test]
    fn regression_n2_empty_key_material_refused() {
        const D: Domain = Domain::new(b"onyx.preuve.ikm.v1");
        const EMPTY: [&[u8]; 7] = [b""; 7];
        let cases: [&[&[u8]]; 3] = [&[], &[b""], &EMPTY];
        for ikm in cases {
            assert_eq!(
                hkdf_sha512(&D, SALT, ikm, &[]).err(),
                Some(CryptoError::EmptyKeyMaterial)
            );
        }
        // Un seul octet, où qu'il soit, suffit ; trop de morceaux reste
        // une erreur de longueur.
        assert!(hkdf_sha512(&D, SALT, &[b"", b"\0"], &[]).is_ok());
        assert_eq!(
            hkdf_sha512(&D, SALT, &[&[][..]; 8], &[]).err(),
            Some(CryptoError::Length)
        );
    }

    /// Relecture I-2, preuves p2a à p2d retournées : plus aucune collision.
    #[test]
    fn regression_i2_two_domains_two_keys() {
        const A: Domain = Domain::new(b"silex.compte.cle");
        const B: Domain = Domain::new(b"silex.compte.cle.v1");
        let ka = hkdf_sha512(&A, SALT, &[IKM], &[b".v1"]).unwrap();
        let kb = hkdf_sha512(&B, SALT, &[IKM], &[]).unwrap();
        assert_ne!(ka.expose(), kb.expose());
    }

    #[test]
    fn regression_i2_context_chosen_by_a_third_party() {
        const FICHIER: Domain = Domain::new(b"ardoise.fichier");
        const NOMS: Domain = Domain::new(b"ardoise.fichier-nom.v1");
        let k1 = hkdf_sha512(&FICHIER, SALT, &[IKM], &[b"-nom.v1"]).unwrap();
        let k2 = hkdf_sha512(&NOMS, SALT, &[IKM], &[]).unwrap();
        assert_ne!(k1.expose(), k2.expose());
    }

    #[test]
    fn regression_i2_context_and_ikm_parts_unambiguous() {
        const D: Domain = Domain::new(b"onyx.preuve.v1");
        let k1 = hkdf_sha512(&D, SALT, &[IKM], &[b"alice", b"admin"]).unwrap();
        let k2 = hkdf_sha512(&D, SALT, &[IKM], &[b"alicea", b"dmin"]).unwrap();
        let k3 = hkdf_sha512(&D, SALT, &[IKM], &[b"aliceadmin"]).unwrap();
        assert_ne!(k1.expose(), k2.expose());
        assert_ne!(k1.expose(), k3.expose());
        let i1 = hkdf_sha512(&D, SALT, &[b"cle-a", b"cle-b"], &[]).unwrap();
        let i2 = hkdf_sha512(&D, SALT, &[b"cle-ac", b"le-b"], &[]).unwrap();
        let i3 = hkdf_sha512(&D, SALT, &[b"cle-acle-b"], &[]).unwrap();
        assert_ne!(i1.expose(), i2.expose());
        assert_ne!(i1.expose(), i3.expose());
    }

    #[test]
    fn hkdf_sha512_ikm_parts_bounded() {
        let d = Domain::new(b"d");
        let parts: [&[u8]; 8] = [b"x"; 8];
        assert!(hkdf_sha512(&d, b"", &parts[..7], &[]).is_ok());
        assert_eq!(
            hkdf_sha512(&d, b"", &parts, &[]).err(),
            Some(CryptoError::Length)
        );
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
    use onyx_crypto::{CryptoError, KdfParams, argon};

    /// Relectures I-5 et N-4 (preuves `p4b` et `n4` retournées) : des
    /// paramètres ruineux ne peuvent plus être **construits**, par aucun
    /// chemin ; il n'y a qu'un constructeur, et `argon2id` ne reçoit que ce
    /// type. Avant 0.9.0, `KdfParams::new(1 Gio, 64, 16)` réussissait.
    #[test]
    fn regression_i5_hostile_parameters_cannot_be_built() {
        assert_eq!(
            KdfParams::new(1_048_576, 64, 16).err(),
            Some(CryptoError::KdfParams)
        );
        for (m, t, p) in [
            (1_048_576, 64, 1),
            (262_145, 3, 1),
            (65_536, 5, 1),
            (65_536, 3, 5),
            (u32::MAX, 3, 1),
            (65_536, u32::MAX, 1),
            (65_536, 3, u32::MAX),
            (u32::MAX, u32::MAX, u32::MAX),
        ] {
            assert_eq!(
                KdfParams::new(m, t, p).err(),
                Some(CryptoError::KdfParams),
                "({m}, {t}, {p})"
            );
        }
        // Sous un plancher aussi, même quand un autre paramètre dépasse.
        for (m, t, p) in [(1, 3, 1), (65_536, 2, 1), (65_536, 3, 0), (1, 64, 16)] {
            assert_eq!(
                KdfParams::new(m, t, p).err(),
                Some(CryptoError::KdfParams),
                "({m}, {t}, {p})"
            );
        }
        // Le plafond lui-même, et le défaut, se construisent.
        let top = KdfParams::new(262_144, 4, 4).unwrap();
        assert_eq!((top.m_kib(), top.t(), top.p()), (262_144, 4, 4));
        let d = KdfParams::DEFAULT;
        assert_eq!(KdfParams::new(d.m_kib(), d.t(), d.p()), Ok(d));
    }

    /// Relecture M-3 : phrase vide refusée.
    #[test]
    fn regression_m3_empty_passphrase_refused() {
        let params = KdfParams::new(65_536, 3, 1).unwrap();
        assert_eq!(
            argon::argon2id(&params, b"", &[0; 16]).err(),
            Some(CryptoError::EmptyPassphrase)
        );
    }

    #[test]
    fn kdf_params_bounds() {
        use onyx_crypto::argon::{M_KIB_MAX, M_KIB_MIN, P_MAX, P_MIN, T_MAX, T_MIN};
        assert!(KdfParams::new(M_KIB_MIN, T_MIN, P_MIN).is_ok());
        assert!(KdfParams::new(M_KIB_MAX, T_MAX, P_MAX).is_ok());
        assert_eq!(
            (M_KIB_MIN, M_KIB_MAX, T_MIN, T_MAX, P_MIN, P_MAX),
            (65_536, 262_144, 3, 4, 1, 4)
        );
        for (m, t, p) in [
            (M_KIB_MIN - 1, T_MIN, P_MIN),
            (M_KIB_MIN, T_MIN - 1, P_MIN),
            (M_KIB_MIN, T_MIN, P_MIN - 1),
        ] {
            assert_eq!(KdfParams::new(m, t, p).err(), Some(CryptoError::KdfParams));
        }
        for (m, t, p) in [
            (M_KIB_MAX + 1, T_MIN, P_MIN),
            (M_KIB_MIN, T_MAX + 1, P_MIN),
            (M_KIB_MIN, T_MIN, P_MAX + 1),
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
    #[cfg_attr(miri, ignore = "raison écrite dans scripts/miri-ignores.txt")]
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
