//! Étiquettes de séparation de domaine, communes à la dérivation (`kdf`) et
//! à la signature (`sign`).
//!
//! Une étiquette est fixe et connue à la compilation ; ce qui varie (nom
//! d'éditeur, identifiant de fichier, rôle) va dans le contexte de
//! `hkdf_sha512`, encadré morceau par morceau, ou dans le message signé,
//! que le client encadre lui-même. Pas de `Box::leak` pour fabriquer une
//! étiquette dynamique (relecture S-5).

use crate::CryptoError;

/// Étiquette de séparation de domaine, non vide, connue à la compilation
/// (`const D: Domain = Domain::new(b"projet.usage.v1");`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Domain(&'static [u8]);

impl Domain {
    /// Domaine de cette étiquette, **pour une constante** : une étiquette
    /// vide y est refusée à la compilation. Hors d'une constante, employer
    /// [`Domain::try_new`], qui ne panique pas.
    ///
    /// # Panics
    /// Si `label` est vide (à la compilation dans une constante).
    #[must_use]
    pub const fn new(label: &'static [u8]) -> Self {
        assert!(!label.is_empty(), "domaine vide");
        Self(label)
    }

    /// Domaine de cette étiquette, sans panique (relecture M-1).
    ///
    /// # Errors
    /// [`CryptoError::EmptyDomain`] si `label` est vide.
    pub const fn try_new(label: &'static [u8]) -> Result<Self, CryptoError> {
        if label.is_empty() {
            Err(CryptoError::EmptyDomain)
        } else {
            Ok(Self(label))
        }
    }

    /// Étiquette.
    #[must_use]
    pub const fn label(&self) -> &'static [u8] {
        self.0
    }
}
