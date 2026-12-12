//! L'interface sûre d'Onyx : nonces à usage unique par construction,
//! séparation de domaine obligatoire, aléa qui refuse. Valeurs de test
//! seulement.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use onyx_crypto::Domain;

#[cfg(feature = "aead")]
mod nonce {
    use onyx_crypto::{CryptoError, EntropySource, Generator, Key32, RandomError, aead};

    /// Source qui rend des octets fixés, puis refuse.
    struct Fixed(Vec<u8>);

    impl EntropySource for Fixed {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            if self.0.len() < out.len() {
                return Err(RandomError);
            }
            let rest = self.0.split_off(out.len());
            out.copy_from_slice(&self.0);
            self.0 = rest;
            Ok(())
        }
    }

    /// Le nonce se lit avant le chiffrement, et ce n'est jamais la réponse
    /// de la source telle quelle (relecture N-A) : il sort du générateur.
    #[test]
    fn nonce_is_read_before_sealing_and_is_not_the_source_answer() {
        let mut rng = Generator::new(Fixed((0u8..64).collect())).unwrap();
        let nonce = aead::Nonce::random(&mut rng).unwrap();
        let bytes = *nonce.bytes();
        assert_ne!(bytes.to_vec(), (0u8..24).collect::<Vec<_>>());
        assert_ne!(bytes.to_vec(), (32u8..56).collect::<Vec<_>>());
        let key = Key32::from_bytes([1; 32]);
        let sealed = aead::seal(&key, nonce, b"aad", b"clair de test").unwrap();
        let opened = aead::open(&key, &bytes, b"aad", &sealed).unwrap();
        assert_eq!(opened.expose(), b"clair de test");
    }

    #[test]
    fn nonce_refused_without_entropy() {
        // Une graine pour créer le générateur, 31 octets ensuite : refus.
        let mut rng = Generator::new(Fixed((0u8..63).collect())).unwrap();
        assert_eq!(
            aead::Nonce::random(&mut rng).err(),
            Some(CryptoError::Random)
        );
    }

    #[test]
    fn nonce_debug_hides_nothing_secret_but_shows_nothing_either() {
        let mut rng = Generator::new(Fixed((9u8..73).collect())).unwrap();
        let nonce = aead::Nonce::random(&mut rng).unwrap();
        assert_eq!(format!("{nonce:?}"), "Nonce(…)");
    }
}

#[cfg(feature = "kdf")]
mod domain {
    use onyx_crypto::{Domain, hkdf_sha512};

    const TEST: Domain = Domain::new(b"onyx.test.v1");

    #[test]
    fn domain_and_context_are_framed_apart() {
        let a = hkdf_sha512(&TEST, b"sel", &[b"abcd"], &[b"xy"]).unwrap();
        let again = hkdf_sha512(&TEST, b"sel", &[b"abcd"], &[b"xy"]).unwrap();
        assert_eq!(a.expose(), again.expose());
        // Le contexte collé à l'étiquette ne donne plus la même clé (I-2).
        let b = hkdf_sha512(&Domain::new(b"onyx.test.v1xy"), b"sel", &[b"abcd"], &[]).unwrap();
        assert_ne!(a.expose(), b.expose());
        let c = hkdf_sha512(&Domain::new(b"onyx.autre.v1"), b"sel", &[b"abcd"], &[b"xy"]).unwrap();
        assert_ne!(a.expose(), c.expose());
        assert_eq!(TEST.label(), b"onyx.test.v1");
    }
}

/// Relecture M-1 : hors constante, `try_new` refuse sans paniquer.
#[test]
fn empty_domain_refused_without_panic() {
    let label: &'static [u8] = b"";
    assert_eq!(
        Domain::try_new(core::hint::black_box(label)),
        Err(onyx_crypto::CryptoError::EmptyDomain)
    );
    assert_eq!(Domain::try_new(b"a").unwrap().label(), b"a");
}

/// Relecture N-11 : `Domain::new` ne panique plus jamais à l'exécution ;
/// la longueur de l'étiquette est dans son type, et une étiquette vide ne
/// compile pas (`compile_fail` de sa documentation), dans une constante
/// comme ailleurs.
#[test]
fn literal_domain_outside_a_constant_never_panics() {
    let d = Domain::new(core::hint::black_box(b"a"));
    assert_eq!(d.label(), b"a");
    let from_array: &'static [u8; 3] = b"abc";
    assert_eq!(Domain::new(from_array), Domain::try_new(b"abc").unwrap());
}
