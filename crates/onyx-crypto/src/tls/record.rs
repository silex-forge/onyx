//! Protection des enregistrements de TLS 1.3 (RFC 8446, § 5.2 et 5.3) :
//! ChaCha20-Poly1305 (RFC 8439), AES-128-GCM et AES-256-GCM (SP 800-38D),
//! nonce de 12 octets, étiquette de 16.
//!
//! **Le nonce n'est jamais tiré ni choisi** : il vaut `iv ⊕ numéro`
//! (numéro d'enregistrement sur 64 bits, gros-boutiste, aligné à droite).
//! Un sens d'une connexion a sa clé et son `iv` ; la garantie « un nonce ne
//! sert qu'une fois sous une clé », qu'Onyx tient pour XChaCha20 par l'aléa
//! (`aead`), est tenue ici par une autre construction :
//!
//! - [`RecordSealer`] (sens émis) garde la clé, l'`iv` et le prochain
//!   numéro ; il est seul à faire naître un [`RecordNonce`], par
//!   [`RecordSealer::next_nonce`], qui avance le numéro et **refuse de
//!   revenir en arrière** ([`RecordSealer::nonce_for`] n'accepte que le
//!   numéro attendu) ;
//! - un [`RecordNonce`] ne se copie ni ne se clone, et
//!   [`RecordSealer::seal`] le consomme : un même nonce scellé deux fois ne
//!   compile pas ; un nonce d'un autre scelleur est refusé
//!   ([`CryptoError::Sequence`]) ;
//! - au bout de 2⁶⁴ − 1 enregistrements, plus de nonce : la clé doit
//!   changer (RFC 8446, § 5.5, impose de toute façon de la changer bien
//!   avant) ;
//! - [`RecordOpener`] (sens reçu) n'ouvre que le numéro attendu, et
//!   n'avance qu'après une étiquette juste.
//!
//! ```
//! use onyx_crypto::tls::record::{AeadAlgorithm, RecordOpener, RecordSealer};
//! // Clé et iv de test seulement.
//! let (key, iv) = ([7u8; 16], [9u8; 12]);
//! let mut sealer = RecordSealer::new(AeadAlgorithm::Aes128Gcm, &key, &iv)?;
//! let mut opener = RecordOpener::new(AeadAlgorithm::Aes128Gcm, &key, &iv)?;
//! let mut record = *b"enregistrement";
//! let nonce = sealer.next_nonce()?;
//! let tag = sealer.seal(nonce, b"en-tete", &mut record)?;
//! opener.open(0, b"en-tete", &mut record, &tag)?;
//! assert_eq!(&record, b"enregistrement");
//! # Ok::<(), onyx_crypto::CryptoError>(())
//! ```
//!
//! ```compile_fail,E0382
//! # use onyx_crypto::tls::record::{AeadAlgorithm, RecordSealer};
//! let mut sealer = RecordSealer::new(AeadAlgorithm::Aes128Gcm, &[7; 16], &[9; 12])?;
//! let nonce = sealer.next_nonce()?;
//! let _ = sealer.seal(nonce, b"", &mut [1u8; 4])?;
//! let _ = sealer.seal(nonce, b"", &mut [2u8; 4])?;
//! # Ok::<(), onyx_crypto::CryptoError>(())
//! ```
//!
//! ```compile_fail,E0599
//! # use onyx_crypto::tls::record::{AeadAlgorithm, RecordSealer};
//! let mut sealer = RecordSealer::new(AeadAlgorithm::Aes128Gcm, &[7; 16], &[9; 12])?;
//! let nonce = sealer.next_nonce()?;
//! let copie = nonce.clone();
//! # Ok::<(), onyx_crypto::CryptoError>(())
//! ```

use aes_gcm::{Aes128Gcm, Aes256Gcm};
use alloc::boxed::Box;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroize;

use crate::CryptoError;
use crate::secret::scrubbed;

/// Longueur du nonce et de l'`iv`.
pub const NONCE_LEN: usize = 12;
/// Longueur de l'étiquette.
pub const TAG_LEN: usize = 16;

/// AEAD d'une suite de TLS 1.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadAlgorithm {
    /// `TLS_AES_128_GCM_SHA256`.
    Aes128Gcm,
    /// `TLS_AES_256_GCM_SHA384`.
    Aes256Gcm,
    /// `TLS_CHACHA20_POLY1305_SHA256`.
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// Longueur de la clé.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
}

/// État de l'AEAD, sur le tas (clés étendues effacées à la libération par
/// les crates, fonction `zeroize`).
enum Cipher {
    Aes128Gcm(Box<Aes128Gcm>),
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

impl Cipher {
    fn new(algorithm: AeadAlgorithm, key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != algorithm.key_len() {
            return Err(CryptoError::Length);
        }
        scrubbed(|| {
            Ok(match algorithm {
                AeadAlgorithm::Aes128Gcm => Self::Aes128Gcm(Box::new(
                    Aes128Gcm::new_from_slice(key).map_err(|_| CryptoError::Length)?,
                )),
                AeadAlgorithm::Aes256Gcm => Self::Aes256Gcm(Box::new(
                    Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Length)?,
                )),
                AeadAlgorithm::ChaCha20Poly1305 => Self::ChaCha20Poly1305(Box::new(
                    ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::Length)?,
                )),
            })
        })
    }

    fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        let nonce = (*nonce).into();
        let buffer = in_out.into();
        scrubbed(|| match self {
            Self::Aes128Gcm(c) => c
                .encrypt_inout_detached(&nonce, aad, buffer)
                .map(Into::into),
            Self::Aes256Gcm(c) => c
                .encrypt_inout_detached(&nonce, aad, buffer)
                .map(Into::into),
            Self::ChaCha20Poly1305(c) => c
                .encrypt_inout_detached(&nonce, aad, buffer)
                .map(Into::into),
        })
        .map_err(|_| CryptoError::Length)
    }

    fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        let nonce = (*nonce).into();
        let tag = (*tag).into();
        let buffer = in_out.into();
        scrubbed(|| match self {
            Self::Aes128Gcm(c) => c.decrypt_inout_detached(&nonce, aad, buffer, &tag),
            Self::Aes256Gcm(c) => c.decrypt_inout_detached(&nonce, aad, buffer, &tag),
            Self::ChaCha20Poly1305(c) => c.decrypt_inout_detached(&nonce, aad, buffer, &tag),
        })
        .map_err(|_| CryptoError::Authentication)
    }
}

/// `iv ⊕ numéro` (RFC 8446, § 5.3).
fn derive(iv: &[u8; NONCE_LEN], seq: u64) -> [u8; NONCE_LEN] {
    let mut nonce = *iv;
    let (_, tail) = nonce.split_at_mut(NONCE_LEN.saturating_sub(8));
    for (n, s) in tail.iter_mut().zip(seq.to_be_bytes()) {
        *n ^= s;
    }
    nonce
}

/// `iv` de 12 octets sur le tas, effacé à la libération.
struct Iv(Box<[u8; NONCE_LEN]>);

impl Drop for Iv {
    fn drop(&mut self) {
        let bytes: &mut [u8; NONCE_LEN] = &mut self.0;
        bytes.zeroize();
    }
}

/// Numéro du prochain scelleur : unique dans le processus, pour qu'un
/// nonce ne serve qu'au scelleur qui l'a fait naître.
static NEXT_SEALER: AtomicU64 = AtomicU64::new(0);

/// Nonce d'un enregistrement : né seulement de [`RecordSealer::next_nonce`]
/// ou de [`RecordSealer::nonce_for`], ni `Clone` ni `Copy`, consommé par
/// [`RecordSealer::seal`].
pub struct RecordNonce {
    bytes: [u8; NONCE_LEN],
    seq: u64,
    sealer: u64,
}

impl RecordNonce {
    /// Numéro d'enregistrement de ce nonce.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }
}

impl fmt::Debug for RecordNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecordNonce(n° {})", self.seq)
    }
}

/// Sens émis d'une connexion : clé, `iv` et prochain numéro. Ni `Clone`
/// ni `Copy` : un scelleur dupliqué rendrait deux fois les mêmes nonces.
pub struct RecordSealer {
    cipher: Cipher,
    iv: Iv,
    next: u64,
    id: u64,
}

impl RecordSealer {
    /// Scelleur de clé `key` (16 octets pour AES-128-GCM, 32 sinon) et
    /// d'`iv` `iv`, au numéro 0.
    ///
    /// # Errors
    /// [`CryptoError::Length`] si la clé n'a pas la longueur de
    /// l'algorithme.
    pub fn new(
        algorithm: AeadAlgorithm,
        key: &[u8],
        iv: &[u8; NONCE_LEN],
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            cipher: Cipher::new(algorithm, key)?,
            iv: Iv(Box::new(*iv)),
            next: 0,
            id: NEXT_SEALER.fetch_add(1, Ordering::Relaxed),
        })
    }

    /// Numéro du prochain enregistrement.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.next
    }

    /// Nonce du prochain enregistrement ; le numéro avance.
    ///
    /// # Errors
    /// [`CryptoError::Sequence`] après 2⁶⁴ − 1 enregistrements.
    pub fn next_nonce(&mut self) -> Result<RecordNonce, CryptoError> {
        let seq = self.next;
        self.next = seq.checked_add(1).ok_or(CryptoError::Sequence)?;
        Ok(RecordNonce {
            bytes: derive(&self.iv.0, seq),
            seq,
            sealer: self.id,
        })
    }

    /// Nonce de l'enregistrement numéro `seq`, pour un appelant qui compte
    /// lui-même (`rustls`) : seulement si `seq` est le numéro attendu, sans
    /// retour en arrière ni saut ; le numéro avance.
    ///
    /// # Errors
    /// [`CryptoError::Sequence`] si `seq` n'est pas le numéro attendu, ou
    /// après 2⁶⁴ − 1 enregistrements.
    pub fn nonce_for(&mut self, seq: u64) -> Result<RecordNonce, CryptoError> {
        if seq != self.next {
            return Err(CryptoError::Sequence);
        }
        self.next_nonce()
    }

    /// Chiffre `in_out` en place sous `nonce`, consommé ; rend l'étiquette.
    ///
    /// # Errors
    /// [`CryptoError::Sequence`] si `nonce` vient d'un autre scelleur ;
    /// [`CryptoError::Length`] si le clair dépasse ce que l'AEAD accepte.
    pub fn seal(
        &self,
        nonce: RecordNonce,
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        if nonce.sealer != self.id {
            return Err(CryptoError::Sequence);
        }
        self.cipher.seal(&nonce.bytes, aad, in_out)
    }

    /// Scellement à nonce choisi, pour rejouer les vecteurs publics
    /// seulement ; construction de test seulement.
    #[cfg(test)]
    pub(crate) fn seal_for_vectors(
        algorithm: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        Cipher::new(algorithm, key)?.seal(nonce, aad, in_out)
    }
}

impl fmt::Debug for RecordSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecordSealer(n° {})", self.next)
    }
}

/// Sens reçu d'une connexion : n'ouvre que le numéro attendu, et n'avance
/// qu'après une étiquette juste.
pub struct RecordOpener {
    cipher: Cipher,
    iv: Iv,
    next: u64,
}

impl RecordOpener {
    /// Ouvreur de clé `key` et d'`iv` `iv`, au numéro 0.
    ///
    /// # Errors
    /// [`CryptoError::Length`] si la clé n'a pas la longueur de
    /// l'algorithme.
    pub fn new(
        algorithm: AeadAlgorithm,
        key: &[u8],
        iv: &[u8; NONCE_LEN],
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            cipher: Cipher::new(algorithm, key)?,
            iv: Iv(Box::new(*iv)),
            next: 0,
        })
    }

    /// Numéro du prochain enregistrement attendu.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.next
    }

    /// Vérifie l'étiquette puis déchiffre `in_out` en place. Sur refus,
    /// `in_out` garde le chiffré et le numéro n'avance pas.
    ///
    /// # Errors
    /// [`CryptoError::Sequence`] si `seq` n'est pas le numéro attendu (ou
    /// après 2⁶⁴ − 1 enregistrements) ; [`CryptoError::Authentication`] si
    /// l'étiquette est fausse.
    pub fn open(
        &mut self,
        seq: u64,
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        if seq != self.next {
            return Err(CryptoError::Sequence);
        }
        let after = seq.checked_add(1).ok_or(CryptoError::Sequence)?;
        self.cipher
            .open(&derive(&self.iv.0, seq), aad, in_out, tag)?;
        self.next = after;
        Ok(())
    }

    /// Ouverture à nonce choisi, pour rejouer les vecteurs publics
    /// seulement ; construction de test seulement.
    #[cfg(test)]
    pub(crate) fn open_for_vectors(
        algorithm: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        Cipher::new(algorithm, key)?.open(nonce, aad, in_out, tag)
    }
}

impl fmt::Debug for RecordOpener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecordOpener(n° {})", self.next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8446, § 5.3 : le numéro, gros-boutiste, s'aligne à droite de
    /// l'`iv` ; les quatre premiers octets restent ceux de l'`iv`.
    #[test]
    fn nonce_is_iv_xor_right_aligned_sequence() {
        let iv = [0xa0u8; NONCE_LEN];
        let n = derive(&iv, 0x0102_0304_0506_0708);
        assert_eq!(
            n,
            [
                0xa0, 0xa0, 0xa0, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8
            ]
        );
        assert_eq!(derive(&iv, 0), iv);
    }

    /// Le dernier numéro sert, puis plus rien : le compteur ne revient
    /// jamais à zéro.
    #[test]
    fn sequence_never_wraps() {
        let mut sealer = RecordSealer::new(AeadAlgorithm::Aes128Gcm, &[1; 16], &[2; 12]).unwrap();
        sealer.next = u64::MAX - 1;
        assert_eq!(sealer.next_nonce().unwrap().seq(), u64::MAX - 1);
        assert_eq!(sealer.next_nonce().unwrap_err(), CryptoError::Sequence);
        assert_eq!(sealer.next_nonce().unwrap_err(), CryptoError::Sequence);
        let mut opener = RecordOpener::new(AeadAlgorithm::Aes128Gcm, &[1; 16], &[2; 12]).unwrap();
        opener.next = u64::MAX;
        assert_eq!(
            opener.open(u64::MAX, b"", &mut [], &[0; 16]),
            Err(CryptoError::Sequence)
        );
    }
}
