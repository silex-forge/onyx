//! SHA-256 (`sha2`) et comparaison à temps constant (`subtle`).

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// SHA-256 de `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Égalité à temps constant (le temps ne dépend que des longueurs).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}
