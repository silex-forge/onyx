//! XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03), par `chacha20poly1305`.
//! Chiffré rendu : chiffré ‖ étiquette de 16 octets.
//!
//! Réutiliser un nonce sous une même clé est impossible par construction :
//! un [`Nonce`] ne naît que de 24 octets tirés d'un [`Generator`] (dont
//! l'état avance à chaque sortie : deux réponses identiques de la source
//! d'entropie ne donnent pas deux fois le même nonce), ne se copie ni ne se
//! clone, et [`seal`] le consomme. Ses octets se lisent avant le
//! chiffrement, pour que l'appelant les écrive dans ses données associées.
//!
//! ```
//! # use onyx_crypto::{aead, EntropySource, Generator, Key32, RandomError};
//! # // Compteur : source de test seulement, jamais une vraie entropie.
//! # struct Test(u8); impl EntropySource for Test {
//! #     fn fill(&mut self, o: &mut [u8]) -> Result<(), RandomError> {
//! #         for b in o { self.0 = self.0.wrapping_add(1); *b = self.0; } Ok(()) } }
//! let key = Key32::from_bytes([0; 32]);
//! let mut rng = Generator::new(Test(0))?;
//! let n = aead::Nonce::random(&mut rng)?;
//! let bytes = *n.bytes();
//! let sealed = aead::seal(&key, n, b"aad", b"vecteur de test")?;
//! assert_eq!(aead::open(&key, &bytes, b"aad", &sealed)?.expose(), b"vecteur de test");
//! # Ok::<(), onyx_crypto::CryptoError>(())
//! ```
//!
//! Le même nonce une seconde fois ne compile pas :
//!
//! ```compile_fail,E0382
//! # use onyx_crypto::{aead, EntropySource, Generator, Key32, RandomError};
//! # // Compteur : source de test seulement, jamais une vraie entropie.
//! # struct Test(u8); impl EntropySource for Test {
//! #     fn fill(&mut self, o: &mut [u8]) -> Result<(), RandomError> {
//! #         for b in o { self.0 = self.0.wrapping_add(1); *b = self.0; } Ok(()) } }
//! let key = Key32::from_bytes([0; 32]);
//! let mut rng = Generator::new(Test(0))?;
//! let n = aead::Nonce::random(&mut rng)?;
//! let _ = aead::seal(&key, n, b"", b"a")?;
//! let _ = aead::seal(&key, n, b"", b"b")?;
//! # Ok::<(), onyx_crypto::CryptoError>(())
//! ```

use alloc::vec::Vec;
#[cfg(test)]
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce};
use core::fmt;
use zeroize::Zeroize;

use crate::secret::scrubbed;
use crate::{CryptoError, EntropySource, Generator, Key32, SecretBytes};

/// Longueur d'un nonce.
pub const NONCE_LEN: usize = 24;
/// Longueur de l'étiquette.
pub const TAG_LEN: usize = 16;

/// Nonce de chiffrement à usage unique, tiré de l'aléa.
pub struct Nonce([u8; NONCE_LEN]);

impl Nonce {
    /// Nonce de 24 octets tirés de `rng` (192 bits : une collision entre
    /// nonces aléatoires est négligeable même après 2^64 messages).
    ///
    /// # Errors
    /// [`CryptoError::Random`] si la source d'entropie refuse ou échoue aux
    /// contrôles de santé ([`Generator::fill`]).
    pub fn random<S: EntropySource>(rng: &mut Generator<S>) -> Result<Self, CryptoError> {
        let mut n = [0u8; NONCE_LEN];
        rng.fill(&mut n)?;
        Ok(Self(n))
    }

    /// Octets du nonce, à écrire à côté du chiffré.
    #[must_use]
    pub fn bytes(&self) -> &[u8; NONCE_LEN] {
        &self.0
    }
}

impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Nonce(…)")
    }
}

fn cipher(key: &Key32) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&(*key.expose()).into())
}

/// Chiffre `plain` sous `key` avec `nonce`, consommé ; rend
/// `chiffré ‖ étiquette`.
///
/// # Errors
/// [`CryptoError::Length`] si le clair dépasse ce que l'AEAD accepte.
pub fn seal(key: &Key32, nonce: Nonce, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(plain.len().saturating_add(TAG_LEN));
    out.extend_from_slice(plain);
    let tag = seal_detached(key, nonce, aad, &mut out);
    finish(&mut out, tag)?;
    Ok(out)
}

/// Chiffre `buf` **sur place**, sans allouer, sous `key` avec `nonce`,
/// consommé ; rend l'étiquette, que l'appelant range à part (pour Ardoise :
/// dans le pointeur de l'étendue, avec les octets du nonce). Même
/// construction que [`seal`] : `buf ‖ étiquette` s'ouvre par [`open`].
///
/// # Errors
/// [`CryptoError::Length`] si le clair dépasse ce que l'AEAD accepte ;
/// `buf` est alors laissé tel quel (le clair appartient à l'appelant).
pub fn seal_detached(
    key: &Key32,
    nonce: Nonce,
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], CryptoError> {
    // Tout ce qui touche la clé, dans le cadre que `scrubbed` réécrit.
    scrubbed(|| {
        cipher(key)
            .encrypt_inout_detached(&XNonce::from(nonce.0), aad, buf.into())
            .map(Into::into)
            .map_err(|_| CryptoError::Length)
    })
}

/// Fin d'un scellement : l'étiquette est ajoutée au chiffré ; si le
/// chiffrement a échoué, le clair copié dans `out` est remis à zéro avant
/// que l'appelant ne rende `out` à l'allocateur. Fonction à part parce que
/// l'échec ne s'obtient pas par [`seal`] (il faudrait un clair de plus de
/// 256 Gio) : elle est testée seule (relecture N-10).
fn finish(out: &mut Vec<u8>, tag: Result<[u8; TAG_LEN], CryptoError>) -> Result<(), CryptoError> {
    match tag {
        Ok(tag) => {
            out.extend_from_slice(&tag);
            Ok(())
        }
        Err(e) => {
            out.as_mut_slice().zeroize();
            Err(e)
        }
    }
}

/// Déchiffre `sealed` (`chiffré ‖ étiquette`) ; l'étiquette est vérifiée
/// avant que le clair soit rendu.
///
/// # Errors
/// [`CryptoError::Authentication`] pour toute modification, ou si `sealed`
/// est plus court que l'étiquette.
pub fn open(
    key: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<SecretBytes, CryptoError> {
    let split = sealed
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(CryptoError::Authentication)?;
    let (body, tag) = sealed.split_at(split);
    let tag = <&[u8; TAG_LEN]>::try_from(tag).map_err(|_| CryptoError::Authentication)?;
    let mut plain = SecretBytes::copy_of(body);
    open_detached(key, nonce, aad, plain.expose_mut(), tag)?;
    Ok(plain)
}

/// Déchiffre `buf` **sur place**, sans allouer ; `tag` est l'étiquette
/// rendue par [`seal_detached`]. L'étiquette est vérifiée avant que le
/// clair soit rendu.
///
/// # Errors
/// [`CryptoError::Authentication`] pour toute modification ; `buf` est
/// alors **remis à zéro** sur toute sa longueur avant le retour : aucun
/// octet non authentifié (ni clair, ni chiffré) n'y survit.
pub fn open_detached(
    key: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), CryptoError> {
    // Tout ce qui touche la clé, dans le cadre que `scrubbed` réécrit.
    let opened = scrubbed(|| {
        cipher(key)
            .decrypt_inout_detached(
                &XNonce::from(*nonce),
                aad,
                (&mut *buf).into(),
                &Tag::from(*tag),
            )
            .map_err(|_| CryptoError::Authentication)
    });
    if opened.is_err() {
        buf.zeroize();
    }
    opened
}

/// XChaCha20-Poly1305 à nonce choisi, par le chemin de [`seal`], pour
/// rejouer les vecteurs publics seulement ; construction de test seulement
/// (un client ne peut pas choisir un nonce : il ne naît que d'un
/// [`Generator`]).
#[cfg(test)]
pub(crate) fn seal_for_vectors(
    key: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    seal(key, Nonce(*nonce), aad, plain)
}

/// ChaCha20-Poly1305 à nonce de 12 octets, pour rejouer le vecteur de la
/// RFC 8439 §2.8.2 seulement (Onyx n'offre que XChaCha20) ; construction de
/// test seulement.
#[cfg(test)]
pub(crate) fn chacha20poly1305_for_vectors(
    key: &Key32,
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut out = plain.to_vec();
    let cipher = ChaCha20Poly1305::new(&(*key.expose()).into());
    let tag = cipher
        .encrypt_inout_detached(&(*nonce).into(), aad, out.as_mut_slice().into())
        .map_err(|_| CryptoError::Length)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Relecture N-10 (mutant I-3f) : si le chiffrement échoue, le clair
    /// copié est remis à zéro, sur toute sa longueur, avant d'être rendu.
    #[test]
    fn failed_seal_erases_the_copied_plaintext() {
        let mut out = b"CLAIR-SECRET-0123456789abcdef".to_vec();
        let len = out.len();
        assert_eq!(
            finish(&mut out, Err(CryptoError::Length)),
            Err(CryptoError::Length)
        );
        assert_eq!(out, alloc::vec![0u8; len]);
    }

    /// Sur succès, le chiffré est gardé et l'étiquette le suit.
    #[test]
    fn successful_seal_appends_the_tag() {
        let mut out = b"chiffre".to_vec();
        assert_eq!(finish(&mut out, Ok([7; TAG_LEN])), Ok(()));
        assert_eq!(&out[..7], b"chiffre");
        assert_eq!(&out[7..], &[7; TAG_LEN]);
    }
}
