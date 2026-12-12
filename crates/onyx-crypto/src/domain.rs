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
    /// Domaine de cette étiquette littérale. Une étiquette vide est refusée
    /// **à la compilation**, où que l'appel soit écrit : la longueur fait
    /// partie du type, et il n'y a aucune panique à l'exécution (relectures
    /// M-1 et N-11 ; jusqu'à 0.10.0, `new` paniquait hors d'une constante).
    /// Pour une étiquette dont la longueur n'est pas dans le type (une
    /// tranche), employer [`Domain::try_new`].
    ///
    /// ```
    /// use onyx_crypto::Domain;
    /// const D: Domain = Domain::new(b"projet.usage.v1");
    /// assert_eq!(Domain::new(b"projet.usage.v1"), D);
    /// ```
    ///
    /// ```compile_fail
    /// let vide = onyx_crypto::Domain::new(b"");
    /// ```
    ///
    /// ```compile_fail
    /// // Une tranche n'a pas sa longueur dans son type : `try_new`.
    /// let tranche: &'static [u8] = b"";
    /// let d = onyx_crypto::Domain::new(tranche);
    /// ```
    #[must_use]
    pub const fn new<const N: usize>(label: &'static [u8; N]) -> Self {
        const { assert!(N != 0, "domaine vide") };
        Self(label)
    }

    /// Domaine de cette étiquette, pour une tranche : une erreur si elle est
    /// vide, jamais de panique (relecture M-1).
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
