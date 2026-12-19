//! Erreurs de la cryptographie.

use core::fmt;

/// Refus d'une opération cryptographique. Aucune variante ne porte de
/// donnée : un refus ne dit jamais pourquoi au-delà de sa nature. De
/// nouvelles variantes viendront avec de nouvelles primitives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// Étiquette AEAD fausse : chiffré, nonce, données associées ou clé
    /// modifiés, ou chiffré plus court que l'étiquette.
    Authentication,
    /// Paramètres de dérivation hors des bornes d’Onyx : Argon2id (64 à
    /// 256 Mio, 3 ou 4 passes, 1 à 4 voies), ou PBKDF2 à zéro tour.
    KdfParams,
    /// Argon2id a échoué (mémoire refusée, entrée trop longue).
    Argon2,
    /// Longueur de sortie impossible pour la dérivation demandée.
    Length,
    /// La source d'aléa a refusé.
    Random,
    /// Clé publique refusée : encodage non canonique, hors de la courbe,
    /// point de petit ordre ou à composante de torsion.
    InvalidKey,
    /// Signature refusée : fausse, malléable, ou moitié manquante.
    Signature,
    /// Étiquette de domaine vide.
    EmptyDomain,
    /// Phrase de passe vide.
    EmptyPassphrase,
    /// Matière d'entrée de HKDF sans aucun octet.
    EmptyKeyMaterial,
    /// Numéro d'enregistrement refusé : autre que celui attendu, épuisé,
    /// ou nonce d'un autre scelleur (TLS).
    Sequence,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Authentication => "authentification refusée",
            Self::KdfParams => "paramètres de dérivation hors bornes",
            Self::Argon2 => "Argon2id a échoué",
            Self::Length => "longueur de dérivation impossible",
            Self::Random => "aléa indisponible",
            Self::InvalidKey => "clé publique refusée",
            Self::Signature => "signature refusée",
            Self::EmptyDomain => "domaine vide",
            Self::EmptyPassphrase => "phrase de passe vide",
            Self::EmptyKeyMaterial => "matière d'entrée vide",
            Self::Sequence => "numéro d'enregistrement refusé",
        })
    }
}

impl core::error::Error for CryptoError {}
