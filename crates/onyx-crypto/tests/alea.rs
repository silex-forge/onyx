//! Aléa (relectures I-6 et N-A). Aucun test statistique ne reconnaît une
//! mauvaise source : ces tests écrivent ce qu'Onyx garantit quand même.
//!
//! 1. Tout tirage passe par le générateur déterministe (`rng::Generator`) :
//!    deux réponses identiques de la source ne donnent jamais deux clés ni
//!    deux nonces identiques dans un même processus, et aucune sortie n'est
//!    la réponse de la source telle quelle. Les six sources faibles de la
//!    preuve `n3` du relecteur (`relecture2.rs`) sont rejouées.
//! 2. Sans source, refus, jamais de repli.
//! 3. Les contrôles de santé (répétition, proportion, continuité) refusent
//!    une panne franche, et rien d'autre : leurs seuils sont éprouvés des
//!    deux côtés, et ce qu'ils laissent passer est écrit.
//!
//! Sources de test seulement.
#![cfg(feature = "random")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::collections::HashSet;

use onyx_crypto::rng::{MAX_DRAW, PROPORTION_CUTOFF, REPETITION_CUTOFF};
use onyx_crypto::{CryptoError, EntropySource, Generator, Key32, RandomError};

// ------------------------------------------------------------ sources

/// Toujours les mêmes octets, toujours `Ok`.
struct Constant(u8);
impl EntropySource for Constant {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        out.fill(self.0);
        Ok(())
    }
}

/// Ne remplit que la première moitié, puis dit `Ok`.
struct Half;
impl EntropySource for Half {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        let half = out.len() / 2;
        for (i, b) in out[..half].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        Ok(())
    }
}

/// Bloquée : rend à chaque appel le même tampon, varié à l'intérieur.
struct Stuck;
impl EntropySource for Stuck {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(29).wrapping_add(3);
        }
        Ok(())
    }
}

/// N'écrit rien et dit `Ok`.
struct Nothing;
impl EntropySource for Nothing {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
        Ok(())
    }
}

/// Générateur déterministe ordinaire, clonable (comme un état dupliqué).
#[derive(Clone)]
struct Prng(u64);
impl Prng {
    fn byte(&mut self) -> u8 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0.to_be_bytes()[0]
    }
}
impl EntropySource for Prng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            *b = self.byte();
        }
        Ok(())
    }
}

/// Fournit `n` fois, puis refuse pour toujours.
struct Dries(Prng, u32);
impl EntropySource for Dries {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        if self.1 == 0 {
            return Err(RandomError);
        }
        self.1 -= 1;
        self.0.fill(out)
    }
}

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

// Les six sources de la preuve `n3` du relecteur, telles quelles.

struct Xs(u64);
impl Xs {
    fn byte(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 24) as u8
    }
}

/// Compteur d'octets 1, 2, 3…
struct Counter(u8);
impl EntropySource for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
        Ok(())
    }
}

/// Motif de 5 octets répété sans fin.
struct Period5(usize);
impl EntropySource for Period5 {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            *b = b"\x11\x22\x33\x44\x55"[self.0 % 5];
            self.0 += 1;
        }
        Ok(())
    }
}

/// Remplissage partiel : un octet sur deux seulement est écrit.
struct EveryOther(Xs);
impl EntropySource for EveryOther {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out.iter_mut().step_by(2) {
            *b = self.0.byte() | 1;
        }
        Ok(())
    }
}

/// Remplissage partiel : les `N` derniers octets ne sont jamais écrits.
struct Short<const N: usize>(Xs);
impl<const N: usize> EntropySource for Short<N> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        let n = out.len().saturating_sub(N);
        for b in &mut out[..n] {
            *b = self.0.byte() | 1;
        }
        Ok(())
    }
}

/// Remplissage partiel : un trou de 14 octets, non aligné (octets 1 à 14).
struct Hole14(Xs);
impl EntropySource for Hole14 {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for (i, b) in out.iter_mut().enumerate() {
            if !(1..15).contains(&i) {
                *b = self.0.byte() | 1;
            }
        }
        Ok(())
    }
}

/// Source « qui rend deux fois la même chose », un appel sur deux : A, B, A,
/// B…
struct Alternating(bool);
impl Alternating {
    fn answer(first: bool) -> [u8; 32] {
        let mut xs = Xs(if first {
            0x1111_2222_3333_4444
        } else {
            0x9999_aaaa_bbbb_cccc
        });
        core::array::from_fn(|_| xs.byte() | 1)
    }
}
impl EntropySource for Alternating {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        let answer = Self::answer(self.0);
        self.0 = !self.0;
        for (b, a) in out.iter_mut().zip(answer.iter().cycle()) {
            *b = *a;
        }
        Ok(())
    }
}

fn refused<S: EntropySource>(source: S) -> bool {
    match Generator::new(source) {
        Err(e) => {
            assert_eq!(e, CryptoError::Random);
            true
        }
        Ok(mut g) => match Key32::random(&mut g) {
            Err(e) => {
                assert_eq!(e, CryptoError::Random);
                true
            }
            Ok(_) => false,
        },
    }
}

// ------------------------------------- N-A : le générateur, pas la source

/// Tirages par boucle (moins sous Miri, qui interprète chaque bloc de
/// ChaCha20).
const ROUNDS: usize = if cfg!(miri) { 5 } else { 1000 };

/// Preuve `n3`, dernière source : avant 0.8.0, `Key32::random` rendait deux
/// fois de suite la même clé, `Nonce::random` deux fois de suite le même
/// nonce, et `c1 ^ c2 = p1 ^ p2`. L'état du générateur avance à chaque
/// sortie : mille clés et mille nonces tirés d'une source qui ne connaît que
/// deux réponses sont tous différents, et aucun n'est une de ces réponses.
#[test]
fn regression_na_alternating_source_never_repeats_a_key_or_a_nonce() {
    let mut rng = Generator::new(Alternating(true)).unwrap();
    let answers = [Alternating::answer(true), Alternating::answer(false)];
    let mut seen = HashSet::new();
    for _ in 0..ROUNDS {
        let key = Key32::random(&mut rng).unwrap();
        assert!(
            !answers.contains(key.expose()),
            "réponse de la source rendue telle quelle"
        );
        assert!(seen.insert(key.expose().to_vec()), "clé répétée");
    }
    for len in [24usize, 16, 12, 8] {
        for _ in 0..ROUNDS {
            let mut out = vec![0u8; len];
            rng.fill(&mut out).unwrap();
            assert!(seen.insert(out), "tirage de {len} octets répété");
        }
    }
}

#[cfg(feature = "aead")]
#[test]
fn regression_na_alternating_source_no_nonce_reuse_under_one_key() {
    use onyx_crypto::aead;
    let mut rng = Generator::new(Alternating(true)).unwrap();
    let k1 = Key32::random(&mut rng).unwrap();
    let k2 = Key32::random(&mut rng).unwrap();
    assert_ne!(k1.expose(), k2.expose(), "la même clé deux fois de suite");
    let n1 = aead::Nonce::random(&mut rng).unwrap();
    let n2 = aead::Nonce::random(&mut rng).unwrap();
    assert_ne!(n1.bytes(), n2.bytes(), "le même nonce deux fois de suite");
    let c1 = aead::seal(&k1, n1, b"", b"message un....").unwrap();
    let c2 = aead::seal(&k1, n2, b"", b"message deux..").unwrap();
    let xor: Vec<u8> = c1.iter().zip(&c2).take(14).map(|(a, b)| a ^ b).collect();
    let leak: Vec<u8> = b"message un...."
        .iter()
        .zip(b"message deux..")
        .map(|(a, b)| a ^ b)
        .collect();
    assert_ne!(xor, leak, "nonce réutilisé : c1 ^ c2 = p1 ^ p2");
}

/// Deux générateurs du même processus, nourris des mêmes réponses (la source
/// alternée, un générateur cloné) : suites différentes, chacun porte son
/// numéro. La limite (deux **processus** clonés) est écrite dans le module
/// et rejouée par le test `same_number_and_seeds_same_output…` de la crate.
#[test]
fn two_generators_fed_the_same_answers_differ_within_a_process() {
    fn first_key<S: EntropySource>(source: S) -> Vec<u8> {
        let mut g = Generator::new(source).unwrap();
        Key32::random(&mut g).unwrap().expose().to_vec()
    }
    assert_ne!(first_key(Alternating(true)), first_key(Alternating(true)));
    let twin = Prng(42);
    assert_ne!(first_key(twin.clone()), first_key(twin));
}

/// Preuve `n3`, cinq premières sources. Avant 0.8.0, toutes étaient
/// acceptées **et rendues telles quelles** (clé `01 02 03 04…`, seize octets
/// nuls sur trente-deux…). Désormais : une panne franche est refusée (un
/// octet sur deux, sept octets oubliés, trou de quatorze octets) ; le
/// compteur et le motif de cinq octets passent les contrôles (aucun test ne
/// les reconnaît, c'est écrit), mais aucune clé n'est leur réponse, et
/// aucune ne se répète.
#[test]
fn regression_na_five_weak_sources_never_come_out_as_keys() {
    assert!(refused(EveryOther(Xs(7))), "un octet sur deux");
    assert!(refused(Short::<7>(Xs(9))), "sept derniers octets oubliés");
    assert!(refused(Hole14(Xs(11))), "trou de quatorze octets");

    let mut seen = HashSet::new();
    let mut rng = Generator::new(Counter(0)).unwrap();
    for _ in 0..ROUNDS / 5 {
        let key = Key32::random(&mut rng).unwrap();
        let k = key.expose();
        assert!(
            !k.windows(2).all(|w| w[1] == w[0].wrapping_add(1)),
            "le compteur de la source est sorti tel quel"
        );
        assert!(seen.insert(k.to_vec()), "clé répétée (compteur)");
    }
    let mut rng = Generator::new(Period5(0)).unwrap();
    for _ in 0..ROUNDS / 5 {
        let key = Key32::random(&mut rng).unwrap();
        let k = key.expose();
        assert!(
            !k.iter().all(|b| b"\x11\x22\x33\x44\x55".contains(b)),
            "le motif de la source est sorti tel quel"
        );
        assert!(seen.insert(k.to_vec()), "clé répétée (motif de 5 octets)");
    }
}

/// Ce que les contrôles de santé ne voient pas, écrit comme limite : cinq
/// octets oubliés (un de moins que le seuil de répétition), et un
/// générateur ordinaire.
#[test]
fn what_the_health_checks_let_through() {
    assert!(!refused(Short::<5>(Xs(9))));
    assert!(!refused(Counter(0)));
    assert!(!refused(Period5(0)));
    assert!(!refused(Alternating(true)));
    assert!(!refused(Prng(42)));
}

// ------------------------------------------- sans source, refus, pas de repli

#[test]
fn no_source_no_generator() {
    assert_eq!(
        Generator::new(Dries(Prng(1), 0)).err(),
        Some(CryptoError::Random)
    );
}

/// La source se tait après la création : chaque tirage est refusé, la
/// sortie est remise à zéro, et le générateur ne continue pas sur son état.
#[test]
fn every_draw_asks_the_source_and_refuses_without_it() {
    let mut rng = Generator::new(Dries(Prng(1), 3)).unwrap();
    assert!(Key32::random(&mut rng).is_ok());
    assert!(Key32::random(&mut rng).is_ok());
    for _ in 0..3 {
        let mut out = [0xeeu8; 40];
        assert_eq!(rng.fill(&mut out), Err(CryptoError::Random));
        assert_eq!(out, [0; 40], "sortie non effacée");
        assert_eq!(Key32::random(&mut rng).err(), Some(CryptoError::Random));
    }
}

#[cfg(feature = "aead")]
#[test]
fn nonce_refused_without_entropy() {
    use onyx_crypto::aead::Nonce;
    let mut rng = Generator::new(Dries(Prng(1), 1)).unwrap();
    assert_eq!(Nonce::random(&mut rng).err(), Some(CryptoError::Random));
}

#[cfg(feature = "sign")]
#[test]
fn signing_key_refused_without_entropy() {
    use onyx_crypto::sign::SigningKey;
    let mut rng = Generator::new(Dries(Prng(1), 1)).unwrap();
    assert_eq!(
        SigningKey::random(&mut rng).err(),
        Some(CryptoError::Random)
    );
}

// --------------------------------------------------------- pannes franches

#[test]
fn regression_i6_constant_source_refused() {
    for byte in [0, 1, 0x5a, 0xff] {
        assert_eq!(
            Generator::new(Constant(byte)).err(),
            Some(CryptoError::Random)
        );
    }
}

#[test]
fn regression_i6_half_filled_and_untouched_seed_refused() {
    assert_eq!(Generator::new(Half).err(), Some(CryptoError::Random));
    assert_eq!(Generator::new(Nothing).err(), Some(CryptoError::Random));
}

/// Source bloquée : sa première graine est variée, le générateur se crée ;
/// la seconde, identique, est refusée au premier tirage, et à tous les
/// suivants.
#[test]
fn regression_i6_stuck_source_refused() {
    let mut rng = Generator::new(Stuck).unwrap();
    for _ in 0..3 {
        assert_eq!(Key32::random(&mut rng).err(), Some(CryptoError::Random));
    }
    #[cfg(feature = "aead")]
    assert_eq!(
        onyx_crypto::aead::Nonce::random(&mut rng).err(),
        Some(CryptoError::Random)
    );
    #[cfg(feature = "sign")]
    assert_eq!(
        onyx_crypto::sign::SigningKey::random(&mut rng).err(),
        Some(CryptoError::Random)
    );
}

// -------------------------------------------- seuils des contrôles de santé

/// Graine variée (valeurs toutes différentes, aucune suite).
fn varied(salt: u8) -> [u8; 32] {
    core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(salt) | 0x80)
}

/// Le générateur accepte-t-il `seed` comme seconde graine ?
fn accepted(seed: [u8; 32]) -> bool {
    let mut rng = Generator::new(Seeds(vec![varied(1), seed])).unwrap();
    let mut out = [0u8; 8];
    match rng.fill(&mut out) {
        Ok(()) => true,
        Err(e) => {
            assert_eq!(e, CryptoError::Random);
            assert_eq!(out, [0; 8]);
            false
        }
    }
}

/// Répétition : `REPETITION_CUTOFF` octets consécutifs égaux sont refusés où
/// qu'ils soient (début, milieu, fin), un de moins est accepté.
#[test]
fn repetition_cutoff_is_exact_at_every_position() {
    assert_eq!(REPETITION_CUTOFF, 6);
    // Sous Miri, début, milieu et fin seulement.
    let step = if cfg!(miri) { 13 } else { 1 };
    for start in (0..=32 - REPETITION_CUTOFF).step_by(step) {
        let mut seed = varied(2);
        seed[start..start + REPETITION_CUTOFF].fill(0x11);
        assert!(!accepted(seed), "suite de 6 en {start}");
        let mut seed = varied(2);
        seed[start..start + REPETITION_CUTOFF - 1].fill(0x11);
        assert!(accepted(seed), "suite de 5 en {start}");
    }
    // Deux suites de cinq, de valeurs voisines et collées, ne font pas une
    // suite de six.
    let mut seed = varied(2);
    seed[0..5].fill(0x11);
    seed[5..10].fill(0x12);
    assert!(accepted(seed));
}

/// Proportion : une valeur présente `PROPORTION_CUTOFF` fois est refusée
/// (sans suite : une place sur trois), une fois de moins est acceptée ; la
/// valeur comptée n'est pas forcément celle du premier octet.
#[test]
fn proportion_cutoff_is_exact() {
    assert_eq!(PROPORTION_CUTOFF, 10);
    for first in [0usize, 1, 2] {
        let spread = |count: usize| {
            let mut seed = varied(3);
            for i in 0..count {
                seed[first + 3 * i] = 0x22;
            }
            seed
        };
        assert!(
            !accepted(spread(PROPORTION_CUTOFF)),
            "dix fois, depuis {first}"
        );
        assert!(
            accepted(spread(PROPORTION_CUTOFF - 1)),
            "neuf fois, depuis {first}"
        );
    }
}

/// Continuité : la graine précédente rendue une seconde fois est refusée ;
/// un seul octet changé (le premier, le dernier) suffit à l'accepter, et une
/// graine plus ancienne revenue plus tard est acceptée (ce contrôle ne voit
/// que la précédente : c'est l'état du générateur qui protège, pas lui).
#[test]
fn continuity_compares_the_whole_previous_seed_and_only_it() {
    assert!(!accepted(varied(1)));
    for i in [0, 31] {
        let mut seed = varied(1);
        seed[i] ^= 1;
        assert!(accepted(seed), "octet {i} changé");
    }
    let mut rng = Generator::new(Seeds(vec![varied(1), varied(2), varied(1), varied(1)])).unwrap();
    let mut out = [0u8; 8];
    rng.fill(&mut out).unwrap();
    rng.fill(&mut out).unwrap();
    assert_eq!(rng.fill(&mut out), Err(CryptoError::Random));
}

/// Une graine refusée n'est pas retenue : la « précédente » reste la
/// dernière acceptée (ici la première, rendue de nouveau après un refus).
#[test]
fn a_refused_seed_is_not_remembered() {
    let mut rng = Generator::new(Seeds(vec![varied(1), [0; 32], varied(1), varied(2)])).unwrap();
    let mut out = [0u8; 8];
    assert_eq!(rng.fill(&mut out), Err(CryptoError::Random));
    assert_eq!(rng.fill(&mut out), Err(CryptoError::Random));
    rng.fill(&mut out).unwrap();
}

// ------------------------------------------------------------- longueurs

/// Toute longueur jusqu'à `MAX_DRAW` est servie en entier (aucun octet du
/// tampon d'origine ne reste), au-delà c'est un refus qui efface la sortie.
#[test]
fn every_length_is_filled_and_too_long_is_refused() {
    let mut rng = Generator::new(Prng(7)).unwrap();
    rng.fill(&mut []).unwrap();
    // Sous Miri, chaque bloc de ChaCha20 est interprété : longueurs réduites
    // (le refus au-delà de `MAX_DRAW` y est joué quand même).
    let (small, large) = if cfg!(miri) {
        (40, [100, 130])
    } else {
        (200, [4096, MAX_DRAW])
    };
    for len in (1..small).chain(large) {
        let mut a = vec![0xeeu8; len];
        let mut b = vec![0x11u8; len];
        rng.fill(&mut a).unwrap();
        rng.fill(&mut b).unwrap();
        if len >= 16 {
            assert_ne!(a, b, "longueur {len}");
            assert!(
                !a.windows(8).any(|w| w == [0xee; 8]) && !a.ends_with(&[0xee; 4]),
                "longueur {len} : tampon non rempli"
            );
        }
    }
    let mut long = vec![0xeeu8; MAX_DRAW + 1];
    assert_eq!(rng.fill(&mut long), Err(CryptoError::Length));
    assert!(long.iter().all(|b| *b == 0), "sortie non effacée");
}

#[test]
fn generator_debug_shows_nothing() {
    let rng = Generator::new(Prng(7)).unwrap();
    assert_eq!(format!("{rng:?}"), "Generator(…)");
}
