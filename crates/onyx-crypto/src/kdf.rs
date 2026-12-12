//! HKDF-SHA-512 (RFC 5869), par `hkdf` et `sha2`, et nettoyage de la pile.
//!
//! La séparation de domaine est obligatoire : toute dérivation nomme un
//! [`Domain`], étiquette non vide placée en tête de `info`. Depuis 0.4.0,
//! chaque morceau (étiquette, contexte, IKM) est précédé de sa longueur
//! (`LE64`) : deux usages qui choisissent des étiquettes différentes, ou un
//! tiers qui choisit un morceau de contexte, ne peuvent pas obtenir la même
//! entrée HKDF (encadrement injectif, conception N8).
//!
//! **Le sel aussi est encadré, depuis 0.11.0** (relecture N-1). HKDF donne
//! le sel pour clé à HMAC, et HMAC confond des clés différentes : il complète
//! de zéros une clé courte et remplace par son empreinte une clé plus longue
//! qu'un bloc. `"sel"`, `"sel\0"` et `"sel"` suivi de huit zéros, un sel
//! vide et seize octets nuls, un sel de 200 octets et son SHA-512 donnaient
//! donc la même clé. Le sel reste la clé de l'extraction (RFC 5869), et il
//! est **répété dans `info`**, précédé de sa longueur, juste après
//! l'étiquette : deux sels différents donnent deux entrées différentes.
//!
//! **Une matière d'entrée vide est refusée** (relecture N-2) : sans aucun
//! octet d'IKM, la sortie ne dépend d'aucun secret.
//!
//! `hkdf` laisse dans ses cadres de pile morts une copie du dernier bloc de
//! sortie (ticket RustCrypto/KDFs#215) ; les copies de clé que font les
//! primitives (états HMAC, tableaux temporaires) y restent aussi. Chaque
//! dérivation écrit directement dans la [`Key32`] rendue, puis
//! [`scrub_stack`] réécrit la zone de pile que ces cadres occupaient. La
//! mesure de ce qui reste est le test `effacement` de cette crate.

#[cfg(test)]
use hkdf::Hkdf;
use hkdf::HkdfExtract;
#[cfg(test)]
use sha2::Sha256;
use sha2::Sha512;
use zeroize::Zeroize;

use crate::{CryptoError, Domain, Key32, scrub_stack};

/// Nombre maximal de morceaux de contexte après l'étiquette du domaine.
pub const MAX_CONTEXT_PARTS: usize = 7;
/// Nombre maximal de morceaux de matière d'entrée.
pub const MAX_IKM_PARTS: usize = 7;

/// HKDF-SHA-512 brute : l'IKM est la concaténation de `ikm`, `info` celle
/// de `info`, sans encadrement. Les sorties brutes ne servent qu'aux
/// vecteurs publics ; toute dérivation d'Onyx passe par [`framed`].
#[inline(never)]
fn raw(salt: &[u8], ikm: &[&[u8]], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    let mut extract = HkdfExtract::<Sha512>::new(Some(salt));
    for part in ikm {
        extract.input_ikm(part);
    }
    let (mut prk, hkdf) = extract.finalize();
    prk.as_mut_slice().zeroize();
    hkdf.expand_multi_info(info, out)
        .map_err(|_| CryptoError::Length)
}

/// Longueur sur 8 octets, petit-boutiste.
fn le64(len: usize) -> [u8; 8] {
    u64::try_from(len).unwrap_or(u64::MAX).to_le_bytes()
}

/// HKDF-SHA-512 encadrée (conception N8) : IKM = `Σ LE64(|mᵢ|) ‖ mᵢ` ;
/// `info` = `LE64(|étiquette|) ‖ étiquette ‖ LE64(|sel|) ‖ sel ‖
/// Σ LE64(|cᵢ|) ‖ cᵢ` ; sel d'extraction = `sel`. Chaque morceau porte sa
/// longueur : deux appels différents donnent deux entrées différentes
/// (injectivité), quelle que soit la façon dont un tiers choisit ses octets,
/// sel compris.
#[inline(never)]
fn framed(
    label: &[u8],
    salt: &[u8],
    ikm: &[&[u8]],
    context: &[&[u8]],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if ikm.len() > MAX_IKM_PARTS || context.len() > MAX_CONTEXT_PARTS {
        return Err(CryptoError::Length);
    }
    if ikm.iter().all(|part| part.is_empty()) {
        return Err(CryptoError::EmptyKeyMaterial);
    }
    let mut ikm_lens = [[0u8; 8]; MAX_IKM_PARTS];
    let mut ikm_parts: [&[u8]; 2 * MAX_IKM_PARTS] = [&[]; 2 * MAX_IKM_PARTS];
    for ((part, len), slots) in ikm
        .iter()
        .zip(ikm_lens.iter_mut())
        .zip(ikm_parts.chunks_exact_mut(2))
    {
        *len = le64(part.len());
        if let [l, p] = slots {
            *l = len;
            *p = part;
        }
    }
    // Étiquette, sel, puis le contexte.
    let mut info_lens = [[0u8; 8]; MAX_CONTEXT_PARTS + 2];
    let mut info_parts: [&[u8]; 2 * (MAX_CONTEXT_PARTS + 2)] = [&[]; 2 * (MAX_CONTEXT_PARTS + 2)];
    for ((part, len), slots) in [&label, &salt]
        .into_iter()
        .chain(context.iter())
        .zip(info_lens.iter_mut())
        .zip(info_parts.chunks_exact_mut(2))
    {
        *len = le64(part.len());
        if let [l, p] = slots {
            *l = len;
            *p = part;
        }
    }
    raw(salt, &ikm_parts, &info_parts, out)
}

/// HKDF-SHA-512, sortie de 32 octets, sous `domain` : IKM et `info`
/// encadrés morceau par morceau, sel compris (voir le module). Deux appels
/// qui diffèrent par le domaine, par le sel, par un morceau de contexte ou
/// d'IKM, ou par le découpage en morceaux, donnent deux entrées HKDF
/// différentes.
///
/// # Errors
/// [`CryptoError::Length`] si `ikm` a plus de [`MAX_IKM_PARTS`] morceaux ou
/// `context` plus de [`MAX_CONTEXT_PARTS`] ;
/// [`CryptoError::EmptyKeyMaterial`] si `ikm` ne contient aucun octet.
pub fn hkdf_sha512(
    domain: &Domain,
    salt: &[u8],
    ikm: &[&[u8]],
    context: &[&[u8]],
) -> Result<Key32, CryptoError> {
    let mut key = Key32::zeroed();
    let result = framed(domain.label(), salt, ikm, context, key.bytes_mut());
    scrub_stack();
    result.map(|()| key)
}

/// HKDF-SHA-512 de longueur quelconque, `info` entière et libre (vide
/// comprise), par le même chemin que [`hkdf_sha512`] : pour rejouer les
/// vecteurs publics seulement (Wycheproof).
///
/// # Errors
/// [`CryptoError::Length`] si `out` dépasse 255 × 64 octets.
#[cfg(test)]
pub(crate) fn hkdf_sha512_for_vectors(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let result = raw(salt, &[ikm], &[info], out);
    scrub_stack();
    result
}

/// HKDF-SHA-256 de longueur quelconque, pour rejouer les vecteurs publics
/// (RFC 5869, Wycheproof) par la même crate seulement (Onyx n'offre que
/// SHA-512).
///
/// # Errors
/// [`CryptoError::Length`] si `out` dépasse 255 × 32 octets.
#[cfg(test)]
pub(crate) fn hkdf_sha256_for_vectors(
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
