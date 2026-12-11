//! Source d'aléa fournie par l'appelant (conception D25) : `rt::random` sur
//! Silex, le système dans les outils de l'hôte, une graine fixe en test.
//!
//! Tout tirage d'Onyx passe par [`fill_checked`], qui applique des tests de
//! santé bon marché (relecture I-6) : un remplissage partiel, une sortie
//! constante ou une source qui rend deux fois la même chose sont refusés.
//! **Ce qui reste indétectable** : un générateur cloné, restauré d'un
//! instantané ou dupliqué par `fork` rend des octets d'apparence aléatoire,
//! les mêmes que son jumeau ; aucun test local ne peut le voir. C'est à la
//! source (le service `entropy` de Silex) de ne jamais être dupliquée.

use core::fmt;

use zeroize::Zeroize;

use crate::CryptoError;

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

/// Longueur d'un morceau examiné par les tests de santé.
const CHUNK: usize = 8;
/// Longueur de la sonde : second tirage comparé au début du premier.
const PROBE: usize = 16;
/// Morceaux comparés deux à deux, au début du tirage.
const PAIRED_CHUNKS: usize = 8;

/// Remplit `out` depuis `rng` et refuse un tirage manifestement faible :
///
/// - **remplissage partiel** : `out` est d'abord mis à zéro ; un morceau de
///   8 octets resté entièrement nul (chaque morceau aligné, et les 8 derniers
///   octets) est refusé ;
/// - **sortie constante ou répétée** : deux morceaux égaux parmi les 64
///   premiers octets sont refusés ;
/// - **source bloquée** : un second tirage de 16 octets, égal aux 16 premiers
///   octets du premier, est refusé.
///
/// Pour une source honnête, chaque test se trompe avec une probabilité de
/// l'ordre de 2^-64. Coût : une mise à zéro, un tirage de 16 octets de plus
/// et quelques comparaisons. Un tirage de moins de 16 octets est fait sur 16
/// octets puis tronqué. En cas de refus, `out` est remis à zéro.
///
/// La pile des tests de santé est balayée ([`crate::scrub_stack`]).
///
/// # Errors
/// [`CryptoError::Random`] si la source refuse ou si un test échoue.
pub fn fill_checked(rng: &mut dyn RandomSource, out: &mut [u8]) -> Result<(), CryptoError> {
    let result = checked(rng, out);
    crate::scrub_stack();
    result
}

#[inline(never)]
fn checked(rng: &mut dyn RandomSource, out: &mut [u8]) -> Result<(), CryptoError> {
    if out.len() < PROBE {
        let mut wide = [0u8; PROBE];
        let result = checked(rng, &mut wide);
        match (result, wide.get(..out.len())) {
            (Ok(()), Some(head)) => out.copy_from_slice(head),
            _ => out.zeroize(),
        }
        wide.zeroize();
        return result;
    }
    out.fill(0);
    let mut probe = [0u8; PROBE];
    let result = draw(rng, out, &mut probe);
    probe.zeroize();
    if result.is_err() {
        out.zeroize();
    }
    result
}

fn draw(
    rng: &mut dyn RandomSource,
    out: &mut [u8],
    probe: &mut [u8; PROBE],
) -> Result<(), CryptoError> {
    rng.fill(out).map_err(|_| CryptoError::Random)?;
    let mut weak = false;
    for chunk in out.chunks_exact(CHUNK) {
        weak |= same(chunk, &[0; CHUNK]);
    }
    if let Some(last) = out.len().checked_sub(CHUNK).and_then(|s| out.get(s..)) {
        weak |= same(last, &[0; CHUNK]);
    }
    let paired = || out.chunks_exact(CHUNK).take(PAIRED_CHUNKS);
    for (i, a) in paired().enumerate() {
        for b in paired().skip(i.saturating_add(1)) {
            weak |= same(a, b);
        }
    }
    rng.fill(probe).map_err(|_| CryptoError::Random)?;
    weak |= out.get(..PROBE).is_some_and(|head| same(head, probe));
    if weak {
        Err(CryptoError::Random)
    } else {
        Ok(())
    }
}

/// Égalité sans sortie anticipée : le tirage deviendra une clé.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
