//! X25519 (RFC 7748), l'échange de clés de TLS 1.3 (groupe `x25519`).
//!
//! La clé secrète est **éphémère** : [`X25519Secret`] ne naît que de l'aléa
//! d'un [`Generator`], ne se copie ni ne se clone, s'efface à la libération,
//! et [`X25519Secret::agree`] la consomme : un second accord avec la même
//! clé ne compile pas.
//!
//! ```compile_fail,E0382
//! # use onyx_crypto::{tls::kx::X25519Secret, EntropySource, Generator, RandomError};
//! # struct Test(u8); impl EntropySource for Test {
//! #     fn fill(&mut self, o: &mut [u8]) -> Result<(), RandomError> {
//! #         for b in o { self.0 = self.0.wrapping_add(1); *b = self.0; } Ok(()) } }
//! let mut rng = Generator::new(Test(0))?;
//! let secret = X25519Secret::random(&mut rng)?;
//! let _ = secret.agree(&[9; 32]);
//! let _ = secret.agree(&[9; 32]);
//! # Ok::<(), onyx_crypto::CryptoError>(())
//! ```
//!
//! Le secret partagé nul (clé publique du pair de petit ordre) est refusé,
//! comme RFC 8446 § 7.4.2 l'exige (« MUST check ») : un pair ne peut pas
//! imposer la valeur du secret. Une clé publique non canonique (u ≥ p, bit
//! de poids fort posé) est acceptée et réduite, comme RFC 7748 § 5 le
//! demande.

use alloc::boxed::Box;
use core::fmt;
use curve25519_dalek::montgomery::MontgomeryPoint;
use zeroize::Zeroize;

use crate::secret::scrubbed;
use crate::{CryptoError, EntropySource, Generator, Key32};

/// Longueur d'une clé publique, d'une clé secrète et du secret partagé.
pub const X25519_LEN: usize = 32;

/// Clé secrète éphémère X25519, rangée sur le tas et effacée à la
/// libération ; consommée par [`X25519Secret::agree`].
pub struct X25519Secret(Box<[u8; X25519_LEN]>);

impl X25519Secret {
    /// Clé de 32 octets tirés de `rng`.
    ///
    /// # Errors
    /// [`CryptoError::Random`] si la source d'entropie refuse ou échoue aux
    /// contrôles de santé.
    pub fn random<S: EntropySource>(rng: &mut Generator<S>) -> Result<Self, CryptoError> {
        let mut secret = Self(Box::new([0; X25519_LEN]));
        rng.fill(secret.0.as_mut_slice())?;
        Ok(secret)
    }

    /// Clé de ces octets, pour rejouer les vecteurs publics seulement ;
    /// construction de test seulement.
    #[cfg(test)]
    pub(crate) fn from_bytes_for_vectors(bytes: [u8; X25519_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// Clé publique, `X25519(k, 9)`, à envoyer au pair.
    #[must_use]
    pub fn public_key(&self) -> [u8; X25519_LEN] {
        scrubbed(|| MontgomeryPoint::mul_base_clamped(*self.0).to_bytes())
    }

    /// Secret partagé avec le pair de clé publique `peer` ; la clé secrète
    /// est consommée (effacée au retour).
    ///
    /// # Errors
    /// [`CryptoError::InvalidKey`] si `peer` n'a pas 32 octets, ou si le
    /// secret partagé est nul (point de petit ordre).
    pub fn agree(self, peer: &[u8]) -> Result<Key32, CryptoError> {
        let peer: [u8; X25519_LEN] = peer.try_into().map_err(|_| CryptoError::InvalidKey)?;
        let mut shared = Key32::zeroed();
        let nonzero = scrubbed(|| {
            let mut bytes = MontgomeryPoint(peer).mul_clamped(*self.0).to_bytes();
            shared.bytes_mut().copy_from_slice(&bytes);
            // Nul ou non, sans brancher sur les octets du secret.
            let any = bytes.iter().fold(0u8, |acc, b| acc | b);
            bytes.zeroize();
            core::hint::black_box(any) != 0
        });
        if nonzero {
            Ok(shared)
        } else {
            Err(CryptoError::InvalidKey)
        }
    }
}

impl Drop for X25519Secret {
    fn drop(&mut self) {
        let bytes: &mut [u8; X25519_LEN] = &mut self.0;
        bytes.zeroize();
    }
}

impl fmt::Debug for X25519Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519Secret(…)")
    }
}
