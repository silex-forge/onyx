//! Étiquettes de séparation de domaine, communes à la dérivation (`kdf`) et
//! à la signature (`sign`).

/// Étiquette de séparation de domaine, non vide, connue à la compilation
/// (`const D: Domain = Domain::new(b"projet.usage.v1");`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Domain(&'static [u8]);

impl Domain {
    /// Domaine de cette étiquette. Employé dans une constante, une étiquette
    /// vide est refusée à la compilation.
    ///
    /// # Panics
    /// Si `label` est vide.
    #[must_use]
    pub const fn new(label: &'static [u8]) -> Self {
        assert!(!label.is_empty(), "domaine vide");
        Self(label)
    }

    /// Étiquette.
    #[must_use]
    pub const fn label(&self) -> &'static [u8] {
        self.0
    }
}
