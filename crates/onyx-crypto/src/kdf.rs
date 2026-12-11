//! HKDF-SHA-512 (RFC 5869), par `hkdf` et `sha2`, et nettoyage de la pile.
//!
//! La séparation de domaine est obligatoire : toute dérivation nomme un
//! [`Domain`], étiquette non vide placée en tête de `info`. Deux usages qui
//! choisissent des étiquettes différentes ne peuvent pas obtenir la même clé.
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

#[inline(never)]
fn derive_into(
    domain: &Domain,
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
    head.copy_from_slice(&[domain.0]);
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
    let result = derive_into(domain, salt, ikm, context, key.bytes_mut());
    scrub_stack();
    result.map(|()| key)
}

/// HKDF-SHA-256 de longueur quelconque, pour rejouer les vecteurs de la
/// RFC 5869 par la même crate seulement (Onyx n'offre que SHA-512).
#[doc(hidden)]
pub fn hkdf_sha256_for_vectors(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    let salt = if salt.is_empty() { None } else { Some(salt) };
    if Hkdf::<Sha256>::new(salt, ikm).expand(info, out).is_err() {
        out.fill(0);
    }
}
