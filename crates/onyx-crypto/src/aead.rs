//! XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03), par `chacha20poly1305`.
//! Format du chiffré : chiffré ‖ étiquette de 16 octets (format §3.5).

use alloc::vec::Vec;
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Tag, XChaCha20Poly1305, XNonce};

use crate::{CryptoError, Key32, SecretBytes, kdf::scrub_stack};

/// Longueur d'un nonce.
pub const NONCE_LEN: usize = 24;
/// Longueur de l'étiquette.
pub const TAG_LEN: usize = 16;

fn cipher(key: &Key32) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&(*key.expose()).into())
}

/// Chiffre `plain` sous `key` ; rend `chiffré ‖ étiquette`.
///
/// # Errors
/// [`CryptoError::Length`] si le clair dépasse ce que l'AEAD accepte.
pub fn seal(
    key: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(plain.len().saturating_add(TAG_LEN));
    out.extend_from_slice(plain);
    let tag =
        cipher(key).encrypt_inout_detached(&XNonce::from(*nonce), aad, out.as_mut_slice().into());
    scrub_stack();
    let tag = tag.map_err(|_| CryptoError::Length)?;
    out.extend_from_slice(&tag);
    Ok(out)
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
    let tag = Tag::try_from(tag).map_err(|_| CryptoError::Authentication)?;
    let mut plain = SecretBytes::copy_of(body);
    let result = cipher(key).decrypt_inout_detached(
        &XNonce::from(*nonce),
        aad,
        plain.expose_mut().into(),
        &tag,
    );
    scrub_stack();
    result.map_err(|_| CryptoError::Authentication)?;
    Ok(plain)
}

/// ChaCha20-Poly1305 à nonce de 12 octets, pour rejouer le vecteur de la
/// RFC 8439 §2.8.2 seulement (le coffre n'emploie que XChaCha20).
#[doc(hidden)]
#[must_use]
pub fn chacha20poly1305_for_vectors(
    key: &Key32,
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
) -> Vec<u8> {
    let mut out = plain.to_vec();
    let cipher = ChaCha20Poly1305::new(&(*key.expose()).into());
    match cipher.encrypt_inout_detached(&(*nonce).into(), aad, out.as_mut_slice().into()) {
        Ok(tag) => out.extend_from_slice(&tag),
        Err(_) => out.clear(),
    }
    out
}
