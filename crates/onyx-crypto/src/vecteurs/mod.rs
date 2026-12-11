//! Vecteurs publics qui exigent les primitives **nues** (sans domaine, à
//! nonce choisi, Argon2id complet) : RFC 8439, RFC 5869, RFC 9106, RFC 8032
//! et Wycheproof. Ces primitives nues (`*_for_vectors`) n'existent que dans
//! la construction de test de la crate (`#[cfg(test)]`, privées) : un client
//! ne peut ni choisir un nonce, ni signer hors domaine, ni descendre sous
//! les planchers d'Argon2id (relecture I-4 ; tests `compile_fail` de
//! `lib.rs`). Aucune clé réelle : des vecteurs publics.

// Tests : les paniques sont les échecs, l'arithmétique et l'indexation
// portent sur des données construites ici.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

/// Ce que le prélude de `std` donnerait (la crate est `no_std`) ; chaque
/// famille n'en emploie qu'une partie.
#[allow(unused_imports)]
pub(crate) mod prelude {
    pub(crate) use std::string::String;
    pub(crate) use std::vec;
    pub(crate) use std::vec::Vec;
}

use prelude::*;

/// Octets d'une chaîne hexadécimale (blancs ignorés).
pub(crate) fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(s.len().is_multiple_of(2), "hexadécimal de longueur impaire");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Source qui rend exactement ces octets au premier tirage, et refuse toute
/// autre longueur. La sonde des tests de santé d'Onyx (second tirage de 16 octets) reçoit un
/// motif fixe, distinct de tout vecteur.
#[cfg(feature = "random")]
pub(crate) struct Exact(pub(crate) Vec<u8>);

#[cfg(feature = "random")]
impl crate::RandomSource for Exact {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), crate::RandomError> {
        if self.0.is_empty() {
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::try_from(i % 256).unwrap_or(0).wrapping_mul(0x3d) ^ 0xa5;
            }
            return Ok(());
        }
        if self.0.len() != out.len() {
            return Err(crate::RandomError);
        }
        out.copy_from_slice(&core::mem::take(&mut self.0));
        Ok(())
    }
}

#[cfg(any(feature = "aead", feature = "kdf", feature = "sign"))]
#[allow(dead_code)]
mod json;
mod rfc;
#[cfg(any(feature = "aead", feature = "kdf", feature = "sign"))]
mod wycheproof;
