//! SHA-256 (`sha2`), d'un seul tenant ou en flux, et comparaison à temps
//! constant (`subtle`).

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// SHA-256 de `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// SHA-256 en flux : `update` autant de fois que voulu, puis `finalize`.
/// Le résultat ne dépend pas du découpage. L'empreinte n'est pas secrète :
/// l'état se clone.
#[derive(Clone, Default)]
pub struct Sha256Stream(Sha256);

impl Sha256Stream {
    /// Calcul vide.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ajoute `data` au message.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Empreinte du message entier.
    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// Égalité à temps constant (le temps ne dépend que des longueurs).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}
