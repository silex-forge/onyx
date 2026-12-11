//! Types secrets (conception D13) : effacés à la libération par `zeroize`,
//! sans `Clone`, sans `Debug` qui montre le contenu.

use alloc::vec::Vec;
use core::fmt;
use zeroize::Zeroize;

use crate::{CryptoError, RandomSource};

/// Clé de 32 octets. Ni `Clone` ni `Copy` :
///
/// ```compile_fail,E0599
/// let k = onyx_crypto::Key32::from_bytes([0; 32]);
/// let copie = k.clone();
/// ```
pub struct Key32([u8; 32]);

impl Key32 {
    /// Clé de ces octets (le tableau passé est copié : à l'appelant
    /// d'effacer le sien s'il le garde).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Clé tirée de `rng`.
    ///
    /// # Errors
    /// [`CryptoError::Random`] si la source refuse.
    pub fn random(rng: &mut dyn RandomSource) -> Result<Self, CryptoError> {
        let mut key = Self([0; 32]);
        rng.fill(&mut key.0).map_err(|_| CryptoError::Random)?;
        Ok(key)
    }

    /// Octets de la clé.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// Zone modifiable, pour qu'une dérivation écrive directement dans la
    /// clé (aucune copie intermédiaire).
    pub(crate) fn bytes_mut(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }
}

impl Drop for Key32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key32(…)")
    }
}

/// Octets secrets de longueur quelconque.
#[derive(Default)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Prend possession de `bytes` (qui sera effacé à la libération).
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Copie de `bytes`.
    #[must_use]
    pub fn copy_of(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// Contenu.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Contenu modifiable (longueur fixe).
    pub fn expose_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Longueur en octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Vrai si vide.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        // Efface toute la capacité, pas seulement la longueur.
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes({} octets)", self.0.len())
    }
}
