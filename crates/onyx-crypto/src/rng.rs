//! Source d'aléa fournie par l'appelant (conception D25) : `rt::random` sur
//! Silex, le système dans les outils de l'hôte, une graine fixe en test.

use core::fmt;

/// La source a refusé de fournir de l'aléa.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("aléa indisponible")
    }
}

/// Source d'octets aléatoires.
pub trait RandomSource {
    /// Remplit `out` entièrement, ou refuse.
    ///
    /// # Errors
    /// [`RandomError`] si la source ne peut pas fournir.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError>;
}
