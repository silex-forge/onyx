//! Outils communs aux tests : hexadécimal, source d'aléa exacte. Chaque fichier de test n'en emploie
//! qu'une partie (`#[allow(dead_code)]` à l'inclusion).

/// Octets d'une chaîne hexadécimale (blancs ignorés).
pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(s.len().is_multiple_of(2), "hexadécimal de longueur impaire");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Source qui rend exactement ces octets (le nonce d'un vecteur public),
/// et refuse toute autre longueur ; La sonde des tests de santé d'Onyx (second tirage de 16 octets) reçoit un motif fixe, distinct de tout vecteur.
#[cfg(feature = "random")]
pub struct Exact(pub Vec<u8>);

#[cfg(feature = "random")]
impl onyx_crypto::RandomSource for Exact {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), onyx_crypto::RandomError> {
        if self.0.is_empty() {
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::try_from(i % 256).unwrap_or(0).wrapping_mul(0x3d) ^ 0xa5;
            }
            return Ok(());
        }
        if self.0.len() != out.len() {
            return Err(onyx_crypto::RandomError);
        }
        out.copy_from_slice(&std::mem::take(&mut self.0));
        Ok(())
    }
}
