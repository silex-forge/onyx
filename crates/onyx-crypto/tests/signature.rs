//! Signatures Ed25519 d'Onyx : vecteurs de la RFC 8032, vérification stricte
//! (clés non canoniques, de petit ordre ou à composante de torsion, `S` non
//! canonique), séparation de domaine, signature hybride. Toutes les clés
//! sont des **vecteurs de test** publics ou tirés d'une graine fixe.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
#![cfg(feature = "sign")]

use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use onyx_crypto::sign::{self, PublicKey, Signature, SigningKey};
use onyx_crypto::{CryptoError, Domain, Key32};

const D: Domain = Domain::new(b"onyx.test.signature.v1");

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

/// RFC 8032, §7.1, TEST 1 à 3 : clé secrète, clé publique, message,
/// signature.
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

fn rfc_key(n: usize) -> SigningKey {
    SigningKey::from_seed(&Key32::from_bytes(unhex(RFC8032[n].0)))
}

/// Les vecteurs de la RFC 8032 (signature nue, sans domaine) sont rejoués
/// dans la crate elle-même (`src/vecteurs/`) : la signature nue n'est pas
/// offerte aux clients (relecture I-4). Ici, la clé publique de chaque
/// vecteur se retrouve depuis sa graine.
#[test]
fn rfc8032_public_keys_from_seeds() {
    for (n, (_, public, _, _)) in RFC8032.iter().enumerate() {
        assert_eq!(
            rfc_key(n).public_key().ed25519(),
            unhex::<32>(public),
            "TEST {}",
            n + 1
        );
    }
}

#[test]
fn any_flipped_bit_is_refused() {
    let key = rfc_key(2);
    let public = key.public_key();
    let msg = b"\xaf\x82";
    let good: [u8; 64] = *key.sign(&D, msg).ed25519();
    assert_eq!(
        sign::verify(&public, &D, msg, &Signature::from_ed25519(good)),
        Ok(())
    );
    // Sous Miri, un bit sur 61 (neuf bits, répartis sur `R` et `S`) :
    // chaque vérification y est longue.
    let step = if cfg!(miri) { 61 } else { 1 };
    for bit in (0..512).step_by(step) {
        let mut bad = good;
        bad[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            sign::verify(&public, &D, msg, &Signature::from_ed25519(bad)),
            Err(CryptoError::Signature),
            "bit {bit}"
        );
    }
    assert_eq!(
        sign::verify(&public, &D, b"\xaf\x83", &Signature::from_ed25519(good)),
        Err(CryptoError::Signature)
    );
}

/// `S + ℓ` : même équation, encodage non canonique (malléabilité).
#[test]
fn non_canonical_s_is_refused() {
    let key = rfc_key(0);
    let public = key.public_key();
    let msg = b"message de test";
    let mut bad: [u8; 64] = *key.sign(&D, msg).ed25519();
    let ell: [u8; 32] = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(bad[32 + i]) + u16::from(ell[i]) + carry;
        bad[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(
        sign::verify(&public, &D, msg, &Signature::from_ed25519(bad)),
        Err(CryptoError::Signature)
    );
}

/// Relecture N-9 : la vérification est **stricte**, et quelque chose le
/// prouve. Pour une clé d'ordre premier, la vérification laxiste de la
/// crate (`Verifier::verify` : recalculer `R`, comparer les octets) et la
/// stricte ne diffèrent que sur une signature à `R` de petit ordre, que seul
/// le détenteur de la clé sait fabriquer : `R` = l'identité, `S = k·a` avec
/// `k = SHA-512(R ‖ A ‖ M)`. Le test la fabrique, montre que l'équation
/// tient (la vérification laxiste l'accepte), et exige qu'Onyx la refuse.
/// Avant 0.10.0, remplacer `verify_strict` par `verify` ne faisait échouer
/// aucun test.
#[test]
fn regression_n9_identity_r_made_by_the_key_holder_is_refused() {
    use ed25519_dalek::Verifier as _;
    use sha2::{Digest as _, Sha512};
    let message = b"message de test";
    // Sous Miri, la première clé de la RFC seulement (plafond de la CI) ;
    // les trois hors Miri.
    let keys = if cfg!(miri) { 1 } else { RFC8032.len() };
    for (n, vector) in RFC8032.iter().enumerate().take(keys) {
        let seed: [u8; 32] = unhex(vector.0);
        let public = rfc_key(n).public_key();
        let signed = sign::signed_message(&D, message);
        // Scalaire secret de la RFC 8032, §5.1.5.
        let hashed: [u8; 64] = Sha512::digest(seed).into();
        let mut a: [u8; 32] = hashed[..32].try_into().unwrap();
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        let a = Scalar::from_bytes_mod_order(a);
        assert_eq!(
            (ED25519_BASEPOINT_POINT * a).compress().to_bytes(),
            public.ed25519()
        );
        let identity = EIGHT_TORSION[0].compress().to_bytes();
        // Audit du 2026-12-24 : l'identité sous ses deux encodages non
        // canoniques aussi (`y = p + 1` ; `x = 0` avec le bit de signe),
        // que `decompress` de curve25519-dalek 5.1.0 lit encore. Aucun
        // vérificateur ne les accepte : le `R` recalculé, canonique, ne
        // leur est pas égal octet pour octet.
        let mut above_p = [0xffu8; 32];
        above_p[0] = 0xee;
        above_p[31] = 0x7f;
        let mut signed_zero = identity;
        signed_zero[31] |= 0x80;
        for (r, lax_accepts) in [(identity, true), (above_p, false), (signed_zero, false)] {
            assert!(
                curve25519_dalek::edwards::CompressedEdwardsY(r)
                    .decompress()
                    .is_some_and(|point| point == EIGHT_TORSION[0]),
                "encodage de l'identité"
            );
            let k: [u8; 64] = Sha512::new()
                .chain_update(r)
                .chain_update(public.ed25519())
                .chain_update(&signed)
                .finalize()
                .into();
            let s = Scalar::from_bytes_mod_order_wide(&k) * a;
            let mut forged = [0u8; 64];
            forged[..32].copy_from_slice(&r);
            forged[32..].copy_from_slice(s.as_bytes());
            // Témoin : pour l'identité canonique l'équation tient, un
            // vérificateur laxiste accepte.
            let lax = ed25519_dalek::VerifyingKey::from_bytes(&public.ed25519()).unwrap();
            assert_eq!(
                lax.verify(&signed, &ed25519_dalek::Signature::from_bytes(&forged))
                    .is_ok(),
                lax_accepts,
                "témoin laxiste"
            );
            assert_eq!(
                sign::verify(&public, &D, message, &Signature::from_ed25519(forged)),
                Err(CryptoError::Signature)
            );
        }
        // La signature honnête du même message, elle, passe.
        assert_eq!(
            sign::verify(&public, &D, message, &rfc_key(n).sign(&D, message)),
            Ok(())
        );
    }
}

/// Les huit points de petit ordre (identité comprise) sont refusés.
#[test]
fn small_order_keys_are_refused() {
    for point in EIGHT_TORSION {
        let bytes = point.compress().to_bytes();
        assert_eq!(
            PublicKey::from_ed25519(&bytes).err(),
            Some(CryptoError::InvalidKey),
            "{bytes:02x?}"
        );
    }
}

/// Une clé honnête plus un point de torsion : valide pour `ed25519-dalek`,
/// refusée par Onyx (composante de torsion).
#[test]
fn mixed_order_keys_are_refused() {
    let honest = rfc_key(0).public_key().ed25519();
    let point = CompressedEdwardsY(honest).decompress().unwrap();
    let mixed = (point + EIGHT_TORSION[1]).compress().to_bytes();
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&mixed).is_ok());
    assert!(
        !ed25519_dalek::VerifyingKey::from_bytes(&mixed)
            .unwrap()
            .is_weak()
    );
    assert_eq!(
        PublicKey::from_ed25519(&mixed).err(),
        Some(CryptoError::InvalidKey)
    );
}

/// `p + y` pour un petit `y` : encodage non canonique d'un point que
/// `ed25519-dalek` accepte, refusé par Onyx (RFC 8032, §5.1.3).
#[test]
fn non_canonical_key_encodings_are_refused() {
    // p = 2^255 - 19, en petit-boutiste.
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    let mut found = 0;
    for y in 0u8..19 {
        for sign_bit in [0u8, 0x80] {
            let mut canonical = [0u8; 32];
            canonical[0] = y;
            canonical[31] |= sign_bit;
            let mut alias = p;
            alias[0] = alias[0].wrapping_add(y);
            alias[31] |= sign_bit;
            let (Some(a), Some(b)) = (
                CompressedEdwardsY(canonical).decompress(),
                CompressedEdwardsY(alias).decompress(),
            ) else {
                continue;
            };
            assert_eq!(a, b);
            assert!(ed25519_dalek::VerifyingKey::from_bytes(&alias).is_ok());
            assert_eq!(
                PublicKey::from_ed25519(&alias).err(),
                Some(CryptoError::InvalidKey),
                "y = {y}, signe {sign_bit:#x}"
            );
            found += 1;
        }
    }
    assert!(found > 0, "aucun encodage non canonique décodable trouvé");
}

#[test]
fn off_curve_key_is_refused() {
    let mut off = [0u8; 32];
    off[0] = 2;
    assert!(CompressedEdwardsY(off).decompress().is_none());
    assert_eq!(
        PublicKey::from_ed25519(&off).err(),
        Some(CryptoError::InvalidKey)
    );
}

#[test]
fn honest_keys_from_any_scalar_are_accepted() {
    // Sous Miri, deux scalaires (un multiple du cofacteur, un grand) ; les
    // cinq hors Miri.
    let scalars: &[u64] = if cfg!(miri) {
        &[8, 0xdead_beef]
    } else {
        &[1, 2, 8, 9, 0xdead_beef]
    };
    for &s in scalars {
        let point = ED25519_BASEPOINT_POINT * Scalar::from(s);
        let bytes = point.compress().to_bytes();
        let key = PublicKey::from_ed25519(&bytes).unwrap();
        assert_eq!(key.ed25519(), bytes);
    }
}

#[test]
fn domain_separated_sign_and_verify() {
    let key = rfc_key(1);
    let public = key.public_key();
    let sig = key.sign(&D, b"message de test");
    assert_eq!(sign::verify(&public, &D, b"message de test", &sig), Ok(()));
    // Autre message, autre domaine, autre clé : refus.
    assert_eq!(
        sign::verify(&public, &D, b"message de tesu", &sig),
        Err(CryptoError::Signature)
    );
    const OTHER: Domain = Domain::new(b"onyx.test.autre.v1");
    assert_eq!(
        sign::verify(&public, &OTHER, b"message de test", &sig),
        Err(CryptoError::Signature)
    );
    assert_eq!(
        sign::verify(&rfc_key(2).public_key(), &D, b"message de test", &sig),
        Err(CryptoError::Signature)
    );
}

/// La frontière entre étiquette et message est encodée : (« ab », « c »)
/// et (« a », « bc ») ne signent pas la même chose.
#[test]
fn domain_and_message_cannot_be_shifted() {
    const AB: Domain = Domain::new(b"ab");
    const A: Domain = Domain::new(b"a");
    let key = rfc_key(0);
    let sig = key.sign(&AB, b"c");
    assert_eq!(
        sign::verify(&key.public_key(), &A, b"bc", &sig),
        Err(CryptoError::Signature)
    );
    assert_eq!(
        sign::signed_message(&AB, b"c"),
        [sign::SIGN_PREFIX, &2u64.to_le_bytes()[..], b"ab", b"c"].concat()
    );
}

#[test]
fn signing_is_deterministic_and_keys_round_trip() {
    let key = rfc_key(0);
    assert_eq!(key.sign(&D, b"m"), key.sign(&D, b"m"));
    let public = key.public_key();
    assert_eq!(PublicKey::from_ed25519(&public.ed25519()).unwrap(), public);
    let sig = key.sign(&D, b"m");
    assert_eq!(Signature::from_ed25519(*sig.ed25519()), sig);
}

#[cfg(feature = "random")]
mod random {
    use super::D;
    use onyx_crypto::sign::{self, SigningKey};
    use onyx_crypto::{CryptoError, EntropySource, Generator, RandomError};

    /// Source qui rend des octets fixés, puis refuse.
    struct Fixed(Vec<u8>);

    impl EntropySource for Fixed {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            if self.0.len() < out.len() {
                return Err(RandomError);
            }
            let rest = self.0.split_off(out.len());
            out.copy_from_slice(&self.0);
            self.0 = rest;
            Ok(())
        }
    }

    /// Deux clés tirées de suite diffèrent, signent et se vérifient ; sans
    /// entropie pour une graine de plus, c'est un refus.
    #[test]
    fn random_keys_differ_sign_and_refuse_without_entropy() {
        let mut rng = Generator::new(Fixed((1u8..=96).collect())).unwrap();
        let a = SigningKey::random(&mut rng).unwrap();
        let b = SigningKey::random(&mut rng).unwrap();
        assert_ne!(a.public_key(), b.public_key());
        for key in [&a, &b] {
            let signature = key.sign(&D, b"message");
            sign::verify(&key.public_key(), &D, b"message", &signature).unwrap();
        }
        assert_eq!(
            SigningKey::random(&mut rng).err(),
            Some(CryptoError::Random)
        );
    }
}

#[test]
fn debug_shows_no_secret() {
    let key = rfc_key(0);
    assert_eq!(format!("{key:?}"), "SigningKey(…)");
    let public = format!("{:?}", key.public_key());
    assert_eq!(
        public,
        "PublicKey(ed25519 d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a)"
    );
}

#[test]
fn errors_are_described_in_french() {
    assert_eq!(CryptoError::InvalidKey.to_string(), "clé publique refusée");
    assert_eq!(CryptoError::Signature.to_string(), "signature refusée");
}
