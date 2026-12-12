//! Aléa : une source d'entropie fournie par l'appelant ([`EntropySource`]),
//! et un générateur déterministe interne ([`Generator`]) par lequel passe
//! tout tirage d'Onyx (clés, nonces, graines de signature).
//!
//! **Qui répond de quoi.** La qualité de l'entropie est la responsabilité de
//! qui implémente [`EntropySource`] : sur Silex, le service `entropy` du
//! système. Onyx ne peut pas la juger : aucun test statistique ne reconnaît
//! une mauvaise source (un compteur, un motif périodique, un générateur
//! cloné ou restauré d'un instantané passent tous les tests possibles ici).
//! Onyx garantit autre chose, par construction :
//!
//! - **sans source, refus** : chaque tirage redemande 32 octets à la source
//!   et propage son refus ; il n'y a aucun repli ;
//! - **jamais deux fois la même sortie dans un processus**, même si la source
//!   répète ses réponses : l'état du générateur avance à chaque sortie, et
//!   chaque générateur porte un numéro unique dans le processus.
//!
//! **Construction** (celle d'`arc4random` d'OpenBSD, à effacement rapide de
//! la clé, « fast key erasure », D. J. Bernstein, 2017), avec ChaCha20
//! (RFC 8439) par la crate `chacha20`. État : une clé `k` de 32 octets ; le
//! nonce de ChaCha20 est `LE64(numéro du générateur) ‖ 00 00 00 00`, le
//! compteur de blocs part de 0 à chaque flux.
//!
//! - *création* : `k = 0³²`, puis un réensemencement ;
//! - *réensemencement* par une graine `s` de 32 octets :
//!   `k ← ChaCha20(k)[0..32] ⊕ s` ;
//! - *tirage* de `n` octets (`n ≤` [`MAX_DRAW`]) : un réensemencement par une
//!   graine fraîche, puis `flux = ChaCha20(k)` ; `k ← flux[0..32]` et la
//!   sortie est `flux[32..32 + n]`. L'ancienne clé est écrasée : l'état
//!   d'après ne permet pas de recalculer une sortie d'avant.
//!
//! **Contrôles de santé**, garde minimale à la manière de SP 800-90B (§4.4),
//! appliqués à chaque graine de 32 octets, lue dans un tampon mis à zéro :
//!
//! - *répétition* : [`REPETITION_CUTOFF`] octets consécutifs égaux ou plus ;
//! - *proportion* : une même valeur d'octet [`PROPORTION_CUTOFF`] fois ou
//!   plus parmi les 32 ;
//! - *continuité* : une graine égale à la précédente du même générateur.
//!
//! Ils attrapent une source en panne franche (rien d'écrit, sortie nulle ou
//! constante, moitié du tampon oubliée, deux fois de suite la même réponse)
//! et **rien d'autre** : un compteur `01 02 03…`, un motif de cinq octets
//! répété, cinq octets oubliés ou une source qui alterne deux réponses les
//! passent. Pour une source parfaite, un refus à tort a une probabilité
//! inférieure à 2⁻³⁴ par graine.

use alloc::boxed::Box;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use zeroize::Zeroize;

use crate::CryptoError;
use crate::secret::scrubbed;

/// La source a refusé de fournir de l'entropie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("aléa indisponible")
    }
}

/// Source d'entropie, fournie par l'appelant : sur Silex, le service
/// `entropy` du système (`rt::random`) ; dans un outil de l'hôte, le système
/// d'exploitation.
///
/// **Qui implémente ce trait répond de la qualité de ses octets** :
/// imprévisibles, jamais rejoués (ni après un clonage, ni après la
/// restauration d'un instantané), et un refus plutôt qu'une sortie douteuse.
/// Onyx ne peut pas le vérifier ; ses contrôles de santé ne voient qu'une
/// panne franche (voir le module). Aucune valeur n'est rendue telle quelle à
/// un client : tout passe par un [`Generator`].
pub trait EntropySource {
    /// Remplit `out` entièrement, ou refuse.
    ///
    /// # Errors
    /// [`RandomError`] si la source ne peut pas fournir.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError>;
}

impl<T: EntropySource + ?Sized> EntropySource for &mut T {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        (**self).fill(out)
    }
}

/// Longueur d'une graine demandée à la source, en octets.
pub const SEED_LEN: usize = 32;
/// Plus long tirage accepté, en octets (2¹⁶, comme une requête de
/// SP 800-90A).
pub const MAX_DRAW: usize = 65_536;
/// Contrôle de répétition : nombre d'octets consécutifs égaux qui fait
/// refuser une graine (SP 800-90B §4.4.1, `C = 1 + ⌈40 / 8⌉` pour une erreur
/// de 2⁻⁴⁰ et 8 bits par octet).
pub const REPETITION_CUTOFF: usize = 6;
/// Contrôle de proportion : nombre d'occurrences d'une même valeur d'octet,
/// parmi les 32 d'une graine, qui la fait refuser (SP 800-90B §4.4.2, fenêtre
/// réduite à la graine ; moins de 2⁻⁴⁰ pour une source parfaite).
pub const PROPORTION_CUTOFF: usize = 10;

/// Numéro du prochain générateur : unique dans le processus.
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// État, sur le tas. Ses secrets (la clé du générateur, puis la dernière
/// graine acceptée, retenue pour le contrôle de continuité) tiennent en un
/// seul tableau, effacé d'un seul geste à la libération.
struct State {
    secrets: [[u8; SEED_LEN]; 2],
    id: u64,
}

impl State {
    fn key(&self) -> &[u8; SEED_LEN] {
        let [key, _] = &self.secrets;
        key
    }

    fn last_seed(&self) -> &[u8; SEED_LEN] {
        let [_, last_seed] = &self.secrets;
        last_seed
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.secrets.zeroize();
    }
}

/// Générateur déterministe d'Onyx (voir le module) : ChaCha20 à effacement
/// rapide de la clé, réensemencé depuis `S` à chaque tirage. Ni `Clone` ni
/// `Copy` : un état dupliqué rendrait deux fois la même suite.
///
/// ```compile_fail,E0599
/// # use onyx_crypto::{rng::Generator, EntropySource, RandomError};
/// # struct Test; impl EntropySource for Test {
/// #     fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> { Err(RandomError) } }
/// let g = Generator::new(Test)?;
/// let copie = g.clone();
/// # Ok::<(), onyx_crypto::CryptoError>(())
/// ```
pub struct Generator<S: EntropySource> {
    source: S,
    state: Box<State>,
}

impl<S: EntropySource> Generator<S> {
    /// Générateur ensemencé depuis `source`.
    ///
    /// # Errors
    /// [`CryptoError::Random`] si la source refuse ou si sa graine échoue
    /// aux contrôles de santé.
    pub fn new(source: S) -> Result<Self, CryptoError> {
        Self::numbered(source, NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }

    fn numbered(source: S, id: u64) -> Result<Self, CryptoError> {
        let mut generator = Self {
            source,
            state: Box::new(State {
                secrets: [[0; SEED_LEN]; 2],
                id,
            }),
        };
        let result = scrubbed(|| reseed(&mut generator.state, &mut generator.source));
        result.map(|()| generator)
    }

    /// Générateur de numéro choisi, pour rejouer les vecteurs de la
    /// construction ; construction de test seulement.
    #[cfg(test)]
    pub(crate) fn numbered_for_vectors(source: S, id: u64) -> Result<Self, CryptoError> {
        Self::numbered(source, id)
    }

    /// Remplit `out` d'octets tirés du générateur, réensemencé d'abord
    /// depuis la source. En cas de refus, `out` est remis à zéro et l'état
    /// du générateur ne change pas. La pile est balayée
    /// ([`crate::scrub_stack`]) : ni la graine, ni la clé du générateur, ni
    /// ce que la source a laissé dans ses propres cadres n'y restent, tant
    /// que la source n'emploie pas plus de pile que la zone réécrite
    /// ([`crate::SCRUB_BYTES`]) ; au-delà, c'est à elle d'effacer.
    ///
    /// # Errors
    /// [`CryptoError::Random`] si la source refuse ou si sa graine échoue
    /// aux contrôles de santé ; [`CryptoError::Length`] si `out` dépasse
    /// [`MAX_DRAW`] octets.
    pub fn fill(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        scrubbed(|| draw(&mut self.state, &mut self.source, out))
    }
}

impl<S: EntropySource> fmt::Debug for Generator<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Generator(…)")
    }
}

/// Flux ChaCha20 de la clé courante, compteur de blocs à 0.
fn stream(state: &State) -> ChaCha20 {
    let mut nonce = [0u8; 12];
    for (n, i) in nonce.iter_mut().zip(state.id.to_le_bytes()) {
        *n = i;
    }
    ChaCha20::new(&(*state.key()).into(), &nonce.into())
}

/// Demande une graine à la source, la contrôle, et la mêle à la clé :
/// `k ← ChaCha20(k)[0..32] ⊕ graine`. Sur refus, l'état ne change pas.
fn reseed(state: &mut State, source: &mut dyn EntropySource) -> Result<(), CryptoError> {
    let mut seed = [0u8; SEED_LEN];
    let mut block = [0u8; SEED_LEN];
    let result = source
        .fill(&mut seed)
        .map_err(|_| CryptoError::Random)
        .and_then(|()| healthy(&seed, state.last_seed()))
        .and_then(|()| {
            stream(state)
                .try_apply_keystream(&mut block)
                .map_err(|_| CryptoError::Random)
        });
    if result.is_ok() {
        let [key, last_seed] = &mut state.secrets;
        for ((k, b), s) in key.iter_mut().zip(block).zip(seed) {
            *k = b ^ s;
        }
        *last_seed = seed;
    }
    seed.zeroize();
    block.zeroize();
    result
}

/// Réensemence, puis tire : `flux = ChaCha20(k)`, `k ← flux[0..32]`,
/// sortie `flux[32..]`.
fn draw(
    state: &mut State,
    source: &mut dyn EntropySource,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let mut next = [0u8; SEED_LEN];
    let result = if out.len() > MAX_DRAW {
        Err(CryptoError::Length)
    } else {
        reseed(state, source).and_then(|()| {
            out.fill(0);
            let mut flux = stream(state);
            flux.try_apply_keystream(&mut next)
                .and_then(|()| flux.try_apply_keystream(out))
                .map_err(|_| CryptoError::Random)
        })
    };
    match result {
        Ok(()) => {
            let [key, _] = &mut state.secrets;
            *key = next;
        }
        Err(_) => out.zeroize(),
    }
    next.zeroize();
    result
}

/// Contrôles de santé d'une graine (voir le module), sans sortie anticipée.
fn healthy(seed: &[u8; SEED_LEN], last: &[u8; SEED_LEN]) -> Result<(), CryptoError> {
    let mut weak = false;
    // Répétition : plus longue suite d'octets consécutifs égaux.
    let mut run = 1usize;
    for pair in seed.windows(2) {
        let equal = matches!(pair, [a, b] if a == b);
        run = if equal { run.saturating_add(1) } else { 1 };
        weak |= run >= REPETITION_CUTOFF;
    }
    // Proportion : occurrences de chaque valeur présente.
    for value in seed {
        weak |= seed.iter().filter(|b| *b == value).count() >= PROPORTION_CUTOFF;
    }
    // Continuité : même graine que la précédente.
    weak |= seed.iter().zip(last).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0;
    if weak {
        Err(CryptoError::Random)
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::items_after_statements
)]
mod tests {
    use std::vec::Vec;

    use super::{EntropySource, Generator, RandomError};

    /// Graines écrites d'avance, puis refus.
    struct Seeds(Vec<[u8; 32]>);
    impl EntropySource for Seeds {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            if self.0.is_empty() {
                return Err(RandomError);
            }
            out.copy_from_slice(&self.0.remove(0));
            Ok(())
        }
    }

    fn seeds() -> Seeds {
        Seeds(
            (0u8..3)
                .map(|i| core::array::from_fn(|j| 1 + 32 * i + u8::try_from(j).unwrap()))
                .collect(),
        )
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Vecteur calculé une fois hors du dépôt par OpenSSL 4.1.0 (Python
    /// 3.14.10, `cryptography` 50.0.2), la construction du module étant
    /// réécrite indépendamment : numéro `0x0123456789abcdef`, graines
    /// `01…20`, `21…40`, `41…60`, tirages de 48 puis 5 octets. VECTEUR DE
    /// TEST.
    #[test]
    fn construction_like_openssl() {
        let mut g = Generator::numbered_for_vectors(seeds(), 0x0123_4567_89ab_cdef).unwrap();
        let mut first = [0u8; 48];
        g.fill(&mut first).unwrap();
        assert_eq!(
            first.to_vec(),
            hex(concat!(
                "808fe10e4425f4865e80581a5f94ab6940f64ec3694eee3f5dfc90432dae2c9c",
                "49469680cedd394ecae2cb2c1685fbdc"
            ))
        );
        let mut second = [0u8; 5];
        g.fill(&mut second).unwrap();
        assert_eq!(second.to_vec(), hex("e41729d00d"));
    }

    /// La limite écrite : même numéro et mêmes graines (un processus cloné,
    /// un instantané restauré dont la source rejoue), même suite. Dans un
    /// même processus, le numéro diffère et la suite aussi.
    #[test]
    fn same_number_and_seeds_same_output_other_number_other_output() {
        let draw = |id| {
            let mut g = Generator::numbered_for_vectors(seeds(), id).unwrap();
            let mut out = [0u8; 32];
            g.fill(&mut out).unwrap();
            out
        };
        assert_eq!(draw(7), draw(7));
        assert_ne!(draw(7), draw(8));
    }

    /// Un tirage refusé ne change pas l'état : la suite reprend comme si le
    /// refus n'avait pas eu lieu.
    #[test]
    fn refused_draw_leaves_the_state_unchanged() {
        let all = seeds().0;
        let mut straight = Generator::numbered_for_vectors(Seeds(all.clone()), 3).unwrap();
        let mut a = [0u8; 24];
        straight.fill(&mut a).unwrap();

        /// Refuse une fois, à l'appel `fail_at`, sans consommer de graine.
        struct Hiccup(Seeds, u32, u32);
        impl EntropySource for Hiccup {
            fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
                self.1 += 1;
                if self.1 == self.2 {
                    return Err(RandomError);
                }
                self.0.fill(out)
            }
        }
        let mut hiccup = Generator::numbered_for_vectors(Hiccup(Seeds(all), 0, 2), 3).unwrap();
        let mut b = [0xeeu8; 24];
        assert!(hiccup.fill(&mut b).is_err());
        assert_eq!(b, [0; 24]);
        // Trop long : refusé aussi sans toucher à l'état ni à la source.
        let mut long = std::vec![0xeeu8; super::MAX_DRAW + 1];
        assert_eq!(hiccup.fill(&mut long), Err(crate::CryptoError::Length));
        hiccup.fill(&mut b).unwrap();
        assert_eq!(a, b);
    }
}
