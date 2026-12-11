//! HKDF-SHA-512 (RFC 5869), par `hkdf` et `sha2`, et nettoyage de la pile.
//!
//! La séparation de domaine est obligatoire : toute dérivation nomme un
//! [`Domain`], étiquette non vide placée en tête de `info`. Deux usages qui
//! choisissent des étiquettes différentes ne peuvent pas obtenir la même clé.
//!
//! `hkdf` laisse dans ses cadres de pile morts une copie du dernier bloc de
//! sortie (ticket RustCrypto/KDFs#215) ; les copies de clé que font les
//! primitives (états HMAC, tableaux temporaires) y restent aussi. Chaque
//! dérivation écrit directement dans la [`Key32`] rendue, puis
//! [`scrub_stack`] réécrit la zone de pile que ces cadres occupaient. La
//! mesure de ce qui reste est le test `effacement` de cette crate.

use hkdf::{Hkdf, HkdfExtract};
use sha2::{Sha256, Sha512};
use zeroize::Zeroize;

use crate::{CryptoError, Domain, Key32, scrub_stack};

#[inline(never)]
fn derive_into(
    label: &[u8],
    salt: &[u8],
    ikm: &[&[u8]],
    context: &[&[u8]],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let mut extract = HkdfExtract::<Sha512>::new(Some(salt));
    for part in ikm {
        extract.input_ikm(part);
    }
    let (mut prk, hkdf) = extract.finalize();
    prk.as_mut_slice().zeroize();
    let mut info: [&[u8]; MAX_CONTEXT_PARTS + 1] = [&[]; MAX_CONTEXT_PARTS + 1];
    let (head, rest) = info.split_at_mut(1);
    head.copy_from_slice(&[label]);
    rest.get_mut(..context.len())
        .ok_or(CryptoError::Length)?
        .copy_from_slice(context);
    hkdf.expand_multi_info(&info, out)
        .map_err(|_| CryptoError::Length)
}

/// Nombre maximal de morceaux de contexte après l'étiquette du domaine.
pub const MAX_CONTEXT_PARTS: usize = 7;

/// HKDF-SHA-512, sortie de 32 octets : `info` = étiquette de `domain` ‖
/// `context`. `ikm` et `context` sont donnés en morceaux, équivalents à leur
/// concaténation.
///
/// # Errors
/// [`CryptoError::Length`] si `context` a plus de [`MAX_CONTEXT_PARTS`]
/// morceaux.
pub fn hkdf_sha512(
    domain: &Domain,
    salt: &[u8],
    ikm: &[&[u8]],
    context: &[&[u8]],
) -> Result<Key32, CryptoError> {
    let mut key = Key32::from_bytes([0; 32]);
    let result = derive_into(domain.label(), salt, ikm, context, key.bytes_mut());
    scrub_stack();
    result.map(|()| key)
}

/// HKDF-SHA-512 de longueur quelconque, `info` entière et libre (vide
/// comprise), par le même chemin que [`hkdf_sha512`] : pour rejouer les
/// vecteurs publics seulement (Wycheproof).
///
/// # Errors
/// [`CryptoError::Length`] si `out` dépasse 255 × 64 octets.
#[doc(hidden)]
pub fn hkdf_sha512_for_vectors(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let result = derive_into(info, salt, &[ikm], &[], out);
    scrub_stack();
    result
}

/// HKDF-SHA-256 de longueur quelconque, pour rejouer les vecteurs publics
/// (RFC 5869, Wycheproof) par la même crate seulement (Onyx n'offre que
/// SHA-512).
///
/// # Errors
/// [`CryptoError::Length`] si `out` dépasse 255 × 32 octets.
#[doc(hidden)]
pub fn hkdf_sha256_for_vectors(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let salt = if salt.is_empty() { None } else { Some(salt) };
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, out)
        .map_err(|_| CryptoError::Length)
}
