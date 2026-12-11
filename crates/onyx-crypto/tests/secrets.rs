//! Types secrets : ce que `Debug` montre exactement, et les accesseurs.
//! Valeurs de test seulement.

#![allow(clippy::unwrap_used)]

use onyx_crypto::{Key32, SecretBytes};

#[test]
fn debug_shows_only_the_shape() {
    assert_eq!(format!("{:?}", Key32::from_bytes([7; 32])), "Key32(…)");
    assert_eq!(
        format!("{:?}", SecretBytes::copy_of(b"vecteur de test")),
        "SecretBytes(15 octets)"
    );
}

#[test]
fn accessors() {
    let empty = SecretBytes::new(Vec::new());
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    let mut s = SecretBytes::copy_of(b"abc");
    assert!(!s.is_empty());
    assert_eq!(s.len(), 3);
    s.expose_mut()[0] = b'x';
    assert_eq!(s.expose(), b"xbc");
    assert_eq!(Key32::from_bytes([9; 32]).expose(), &[9; 32]);
}

#[test]
#[cfg(feature = "random")]
fn random_error_is_described_in_french() {
    assert_eq!(onyx_crypto::RandomError.to_string(), "aléa indisponible");
}

#[test]
fn errors_are_described_in_french() {
    use onyx_crypto::CryptoError;
    for (e, text) in [
        (CryptoError::Authentication, "authentification refusée"),
        (CryptoError::KdfParams, "paramètres d'Argon2id hors bornes"),
        (CryptoError::Argon2, "Argon2id a échoué"),
        (CryptoError::Length, "longueur de dérivation impossible"),
        (CryptoError::Random, "aléa indisponible"),
        (CryptoError::EmptyDomain, "domaine vide"),
        (
            CryptoError::KdfPolicy,
            "paramètres d'Argon2id au-delà de la politique",
        ),
        (CryptoError::EmptyPassphrase, "phrase de passe vide"),
    ] {
        assert_eq!(e.to_string(), text);
    }
}
