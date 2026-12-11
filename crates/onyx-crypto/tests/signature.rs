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

#[test]
fn rfc8032_sign_and_verify_raw() {
    for (n, (_, public, msg, sig)) in RFC8032.iter().enumerate() {
        let key = rfc_key(n);
        assert_eq!(
            key.public_key().ed25519(),
            unhex::<32>(public),
            "TEST {}",
            n + 1
        );
        let expected = Signature::from_ed25519(unhex(sig));
        assert_eq!(sign::ed25519_sign_for_vectors(&key, msg), expected);
        let public = PublicKey::from_ed25519(&unhex(public)).unwrap();
        assert_eq!(
            sign::ed25519_verify_for_vectors(&public, msg, &expected),
            Ok(())
        );
    }
}

#[test]
fn any_flipped_bit_is_refused() {
    let (_, public, msg, sig) = RFC8032[2];
    let public = PublicKey::from_ed25519(&unhex(public)).unwrap();
    let good: [u8; 64] = unhex(sig);
    // Sous Miri, un bit sur 61 (neuf bits, répartis sur `R` et `S`) :
    // chaque vérification y est longue.
    let step = if cfg!(miri) { 61 } else { 1 };
    for bit in (0..512).step_by(step) {
        let mut bad = good;
        bad[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            sign::ed25519_verify_for_vectors(&public, msg, &Signature::from_ed25519(bad)),
            Err(CryptoError::Signature),
            "bit {bit}"
        );
    }
    assert_eq!(
        sign::ed25519_verify_for_vectors(&public, b"\xaf\x83", &Signature::from_ed25519(good)),
        Err(CryptoError::Signature)
    );
}

/// `S + ℓ` : même équation, encodage non canonique (malléabilité).
#[test]
fn non_canonical_s_is_refused() {
    let (_, public, msg, sig) = RFC8032[0];
    let public = PublicKey::from_ed25519(&unhex(public)).unwrap();
    let mut bad: [u8; 64] = unhex(sig);
    let ell: [u8; 32] = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(bad[32 + i]) + u16::from(ell[i]) + carry;
        bad[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(
        sign::ed25519_verify_for_vectors(&public, msg, &Signature::from_ed25519(bad)),
        Err(CryptoError::Signature)
    );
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
    for s in [1u64, 2, 8, 9, 0xdead_beef] {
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
    // Une signature brute ne vaut pas sous un domaine, et inversement.
    let raw = sign::ed25519_sign_for_vectors(&key, b"message de test");
    assert_eq!(
        sign::verify(&public, &D, b"message de test", &raw),
        Err(CryptoError::Signature)
    );
    assert_eq!(
        sign::ed25519_verify_for_vectors(&public, b"message de test", &sig),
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
        [&2u64.to_le_bytes()[..], b"ab", b"c"].concat()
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
    use super::{RFC8032, rfc_key, unhex};
    use onyx_crypto::sign::SigningKey;
    use onyx_crypto::{CryptoError, RandomError, RandomSource};

    /// Source qui rend des octets fixés, puis refuse.
    struct Fixed(Vec<u8>);

    impl RandomSource for Fixed {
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

    #[test]
    fn random_key_comes_from_the_source_and_refuses_without_entropy() {
        let seed: [u8; 32] = unhex(RFC8032[0].0);
        let key = SigningKey::random(&mut Fixed(seed.to_vec())).unwrap();
        assert_eq!(key.public_key(), rfc_key(0).public_key());
        assert_eq!(
            SigningKey::random(&mut Fixed(vec![0; 31])).err(),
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
