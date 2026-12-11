//! L'interface sûre d'Onyx : nonces à usage unique par construction,
//! séparation de domaine obligatoire, aléa qui refuse. Valeurs de test
//! seulement.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use onyx_crypto::Domain;

#[cfg(feature = "aead")]
mod nonce {
    use onyx_crypto::{CryptoError, Key32, RandomError, RandomSource, aead};

    /// Source qui rend des octets fixés, puis refuse (la sonde des tests de
    /// santé compte : elle est fournie par l'appelant du test).
    struct Fixed(Vec<u8>);

    impl RandomSource for Fixed {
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

    #[test]
    fn nonce_comes_from_the_source_and_is_read_before_sealing() {
        let mut rng = Fixed((0u8..40).collect());
        let nonce = aead::Nonce::random(&mut rng).unwrap();
        let bytes = *nonce.bytes();
        assert_eq!(bytes.to_vec(), (0u8..24).collect::<Vec<_>>());
        let key = Key32::from_bytes([1; 32]);
        let sealed = aead::seal(&key, nonce, b"aad", b"clair de test").unwrap();
        let opened = aead::open(&key, &bytes, b"aad", &sealed).unwrap();
        assert_eq!(opened.expose(), b"clair de test");
    }

    #[test]
    fn nonce_refused_without_entropy() {
        let mut rng = Fixed(vec![0; 23]);
        assert_eq!(
            aead::Nonce::random(&mut rng).err(),
            Some(CryptoError::Random)
        );
    }

    #[test]
    fn nonce_debug_hides_nothing_secret_but_shows_nothing_either() {
        let nonce = aead::Nonce::random(&mut Fixed((9u8..49).collect())).unwrap();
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

#[test]
#[should_panic(expected = "domaine vide")]
fn empty_domain_is_refused() {
    let label: &'static [u8] = b"";
    let _ = Domain::new(core::hint::black_box(label));
}
