//! Erreurs de la cryptographie.

use core::fmt;

/// Refus d'une opération cryptographique. Aucune variante ne porte de
/// donnée : un refus ne dit jamais pourquoi au-delà de sa nature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// Étiquette AEAD fausse : chiffré, nonce, données associées ou clé
    /// modifiés, ou chiffré plus court que l'étiquette.
    Authentication,
    /// Paramètres d'Argon2id hors des bornes du format (§2.3).
    KdfParams,
    /// Argon2id a échoué (mémoire refusée, entrée trop longue).
    Argon2,
    /// Longueur de sortie impossible pour la dérivation demandée.
    Length,
    /// La source d'aléa a refusé.
    Random,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Authentication => "authentification refusée",
            Self::KdfParams => "paramètres d'Argon2id hors bornes",
            Self::Argon2 => "Argon2id a échoué",
            Self::Length => "longueur de dérivation impossible",
            Self::Random => "aléa indisponible",
        })
    }
}

impl core::error::Error for CryptoError {}
