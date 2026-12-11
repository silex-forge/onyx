//! Relecture I-6 : tests de santé de l'aléa. Les sources de la preuve
//! `p01_nonce_et_alea.rs` du relecteur (constante, nulle, à moitié remplie)
//! sont refusées ; une source bloquée aussi ; un générateur cloné, lui,
//! reste indétectable, et un test l'écrit. Sources de test seulement.
#![cfg(feature = "random")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use onyx_crypto::rng::fill_checked;
use onyx_crypto::{CryptoError, Key32, RandomError, RandomSource};

/// Toujours les mêmes octets, toujours `Ok`.
struct Constant(u8);
impl RandomSource for Constant {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        out.fill(self.0);
        Ok(())
    }
}

/// Ne remplit que la première moitié, puis dit `Ok`.
struct Half;
impl RandomSource for Half {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        let half = out.len() / 2;
        for (i, b) in out[..half].iter_mut().enumerate() {
            *b = u8::try_from(i % 251)
                .unwrap()
                .wrapping_mul(7)
                .wrapping_add(1);
        }
        Ok(())
    }
}

/// Bloquée : rend à chaque appel le même tampon, varié à l'intérieur.
struct Stuck;
impl RandomSource for Stuck {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::try_from(i % 251)
                .unwrap()
                .wrapping_mul(29)
                .wrapping_add(3);
        }
        Ok(())
    }
}

/// Générateur déterministe ordinaire, clonable (comme un état dupliqué).
#[derive(Clone)]
struct Prng(u64);
impl RandomSource for Prng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *b = self.0.to_be_bytes()[0];
        }
        Ok(())
    }
}

#[test]
fn regression_i6_constant_source_refused() {
    for byte in [0, 1, 0x5a, 0xff] {
        assert_eq!(
            Key32::random(&mut Constant(byte)).err(),
            Some(CryptoError::Random)
        );
    }
}

#[test]
fn regression_i6_half_filled_key_refused() {
    assert_eq!(Key32::random(&mut Half).err(), Some(CryptoError::Random));
}

#[test]
fn regression_i6_stuck_source_refused() {
    assert_eq!(Key32::random(&mut Stuck).err(), Some(CryptoError::Random));
}

#[cfg(feature = "aead")]
#[test]
fn regression_i6_weak_nonces_refused() {
    use onyx_crypto::aead::Nonce;
    for source in [
        &mut Constant(0) as &mut dyn RandomSource,
        &mut Constant(7),
        &mut Half,
        &mut Stuck,
    ] {
        assert_eq!(Nonce::random(source).err(), Some(CryptoError::Random));
    }
}

#[cfg(feature = "sign")]
#[test]
fn regression_i6_weak_signing_seed_refused() {
    use onyx_crypto::sign::SigningKey;
    assert_eq!(
        SigningKey::random(&mut Half).err(),
        Some(CryptoError::Random)
    );
    assert_eq!(
        SigningKey::random(&mut Constant(0)).err(),
        Some(CryptoError::Random)
    );
}

/// Limite écrite : deux copies d'un même générateur donnent la même clé, et
/// rien localement ne peut le voir (chaque tirage est d'apparence
/// aléatoire). C'est à la source de ne jamais être dupliquée.
#[test]
fn cloned_generator_stays_undetectable() {
    let mut a = Prng(42);
    let mut b = a.clone();
    let ka = Key32::random(&mut a).unwrap();
    let kb = Key32::random(&mut b).unwrap();
    assert_eq!(ka.expose(), kb.expose());
}

/// Une source honnête passe à toute longueur, et c'est bien son tirage qui
/// est rendu : en entier, ou pour moins de 16 octets, le début d'un tirage
/// de 16 (mutant « tirage court rendu nul » tué).
#[test]
fn honest_looking_source_accepted_for_every_length() {
    let mut rng = Prng(7);
    for len in 0..200 {
        let mut twin = rng.clone();
        let mut out = vec![0u8; len];
        fill_checked(&mut rng, &mut out).unwrap();
        let mut expected = vec![0u8; len.max(16)];
        twin.fill(&mut expected).unwrap();
        assert_eq!(out, expected[..len], "longueur {len}");
    }
}

/// Remplissage partiel de n'importe quelle longueur : le tail laissé à zéro
/// contient toujours un morceau de 8 octets examiné (y compris les 8
/// derniers, pour une longueur qui n'est pas multiple de 8).
#[test]
fn half_fill_refused_at_every_length() {
    for len in 0..200 {
        let mut out = vec![0xeeu8; len];
        assert_eq!(
            fill_checked(&mut Half, &mut out),
            Err(CryptoError::Random),
            "longueur {len}"
        );
        assert!(out.iter().all(|b| *b == 0), "longueur {len} : non effacé");
    }
}

/// Une source qui ne remplit rien (et dit `Ok`) est refusée : la mise à
/// zéro préalable rend le défaut visible.
/// Un bloc de 8 octets nuls au-delà des 64 premiers (que la recherche de
/// blocs égaux ne voit pas) suffit au refus, et deux tels blocs aussi : la
/// détection ne se compense pas (mutants `|=` → `&=` et `^=` de `draw`
/// tués).
#[test]
fn zero_chunks_past_the_paired_window_refused() {
    struct Holes(Prng, &'static [usize]);
    impl RandomSource for Holes {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            self.0.fill(out)?;
            for &at in self.1 {
                if let Some(chunk) = out.get_mut(at..at + 8) {
                    chunk.fill(0);
                }
            }
            Ok(())
        }
    }
    for holes in [&[80][..], &[80, 120][..], &[80, 120, 160][..]] {
        let mut out = [0u8; 200];
        assert_eq!(
            fill_checked(&mut Holes(Prng(11), holes), &mut out),
            Err(CryptoError::Random),
            "blocs nuls en {holes:?}"
        );
        assert_eq!(out, [0u8; 200]);
    }
}

#[test]
fn untouched_buffer_refused() {
    struct Nothing;
    impl RandomSource for Nothing {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
            Ok(())
        }
    }
    let mut out = [0x77u8; 32];
    assert_eq!(
        fill_checked(&mut Nothing, &mut out),
        Err(CryptoError::Random)
    );
}

/// Deux morceaux égaux parmi les 64 premiers octets : refusé, même si le
/// reste est varié.
#[test]
fn repeated_chunk_refused() {
    struct Repeat(u8);
    impl RandomSource for Repeat {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            for (i, b) in out.iter_mut().enumerate() {
                self.0 = self.0.wrapping_add(1);
                *b = if (16..24).contains(&i) {
                    out_byte(i - 16)
                } else if i < 8 {
                    out_byte(i)
                } else {
                    self.0
                };
            }
            Ok(())
        }
    }
    fn out_byte(i: usize) -> u8 {
        u8::try_from(i).unwrap().wrapping_mul(31).wrapping_add(200)
    }
    let mut out = [0u8; 40];
    assert_eq!(
        fill_checked(&mut Repeat(0), &mut out),
        Err(CryptoError::Random)
    );
}

/// Une source qui refuse au second tirage (la sonde) fait refuser le tout.
#[test]
fn refusing_probe_refused() {
    struct Once(bool);
    impl RandomSource for Once {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            if self.0 {
                return Err(RandomError);
            }
            self.0 = true;
            Prng(3).fill(out)
        }
    }
    let mut out = [0u8; 32];
    assert_eq!(
        fill_checked(&mut Once(false), &mut out),
        Err(CryptoError::Random)
    );
    assert_eq!(out, [0; 32]);
}
