//! HKDF-SHA-512 (RFC 5869), par `hkdf` et `sha2`, et nettoyage de la pile.
//!
//! `hkdf` laisse dans ses cadres de pile morts une copie du dernier bloc de
//! sortie (ticket RustCrypto/KDFs#215, questions Q9) ; les copies de clé que
//! font les primitives (états HMAC, tableaux temporaires) y restent aussi.
//! Chaque dérivation écrit directement dans la [`Key32`] rendue, puis
//! [`scrub_stack`] réécrit la zone de pile que ces cadres occupaient. La
//! mesure de ce qui reste est le test `effacement` de `obsidienne-fuzz`.

use hkdf::{Hkdf, HkdfExtract};
use sha2::{Sha256, Sha512};
use zeroize::Zeroize;

use crate::{CryptoError, Key32};

/// Taille de la zone de pile réécrite par [`scrub_stack`] : plus que la
/// profondeur cumulée des cadres de `hkdf`, `hmac`, `sha2` et
/// `chacha20poly1305` mesurée sur l'hôte (test `effacement`).
#[cfg(not(miri))]
pub const SCRUB_BYTES: usize = 16 * 1024;
/// Sous Miri, la pile n'a pas de cadres morts à relire (Miri ne
/// l'interprète pas comme la machine) : la zone est réduite pour que
/// l'interprétation reste praticable, le code exercé étant le même.
#[cfg(miri)]
pub const SCRUB_BYTES: usize = 256;

/// Réécrit de zéros `SCRUB_BYTES` octets de pile sous le cadre appelant :
/// les cadres morts des primitives appelées juste avant y étaient.
/// L'écriture passe par `zeroize` (volatile) : le compilateur ne peut pas
/// la retirer.
#[inline(never)]
pub fn scrub_stack() {
    let mut zone = [0xa5u8; SCRUB_BYTES];
    zone.zeroize();
    core::hint::black_box(&zone);
}

#[inline(never)]
fn derive_into(
    salt: &[u8],
    ikm: &[&[u8]],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let mut extract = HkdfExtract::<Sha512>::new(Some(salt));
    for part in ikm {
        extract.input_ikm(part);
    }
    let (mut prk, hkdf) = extract.finalize();
    prk.as_mut_slice().zeroize();
    hkdf.expand_multi_info(info, out)
        .map_err(|_| CryptoError::Length)
}

/// HKDF-SHA-512 : `ikm` et `info` sont donnés en morceaux, équivalents à
/// leur concaténation ; sortie de 32 octets.
///
/// # Errors
/// [`CryptoError::Length`] (impossible pour 32 octets, gardé par sûreté).
pub fn hkdf_sha512(salt: &[u8], ikm: &[&[u8]], info: &[&[u8]]) -> Result<Key32, CryptoError> {
    let mut key = Key32::from_bytes([0; 32]);
    let result = derive_into(salt, ikm, info, key.bytes_mut());
    scrub_stack();
    result.map(|()| key)
}

/// HKDF-SHA-256 de longueur quelconque, pour rejouer les vecteurs de la
/// RFC 5869 par la même crate seulement (le coffre n'emploie que SHA-512).
#[doc(hidden)]
pub fn hkdf_sha256_for_vectors(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    let salt = if salt.is_empty() { None } else { Some(salt) };
    if Hkdf::<Sha256>::new(salt, ikm).expand(info, out).is_err() {
        out.fill(0);
    }
}
