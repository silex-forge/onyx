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

/// Scellement détaché, sur place (0.17.0) : l'étiquette est rangée à part,
/// le tampon de l'appelant devient le chiffré, puis le clair.
#[cfg(feature = "aead")]
mod detached {
    use onyx_crypto::{CryptoError, EntropySource, Generator, Key32, RandomError, aead};

    /// Compteur : source de test seulement, jamais une vraie entropie.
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

    const PLAIN: &[u8] = b"etendue de test, quelques octets de clair";

    fn sealed(key: &Key32, aad: &[u8]) -> ([u8; 24], Vec<u8>, [u8; 16]) {
        let mut rng = Generator::new(Counter(3)).unwrap();
        let nonce = aead::Nonce::random(&mut rng).unwrap();
        let bytes = *nonce.bytes();
        let mut buf = PLAIN.to_vec();
        let tag = aead::seal_detached(key, nonce, aad, &mut buf).unwrap();
        (bytes, buf, tag)
    }

    #[test]
    fn sealed_in_place_then_opened_in_place() {
        let key = Key32::from_bytes([5; 32]);
        let (nonce, mut buf, tag) = sealed(&key, b"aad");
        assert_ne!(buf, PLAIN, "le tampon devient le chiffré");
        assert_eq!(buf.len(), PLAIN.len(), "sur place : même longueur");
        aead::open_detached(&key, &nonce, b"aad", &mut buf, &tag).unwrap();
        assert_eq!(buf, PLAIN);
    }

    /// Le détaché et l'attaché sont la même construction : `chiffré ‖
    /// étiquette` s'ouvre par `open`.
    #[test]
    fn detached_is_the_attached_form_split() {
        let key = Key32::from_bytes([6; 32]);
        let (nonce, mut joined, tag) = sealed(&key, b"aad");
        joined.extend_from_slice(&tag);
        assert_eq!(
            aead::open(&key, &nonce, b"aad", &joined).unwrap().expose(),
            PLAIN
        );
    }

    /// Toute modification (chiffré, étiquette, données associées, nonce,
    /// clé) est refusée, et le tampon est remis à zéro sur toute sa
    /// longueur : aucun octet non authentifié ne survit.
    #[test]
    fn any_change_refused_and_buffer_zeroed() {
        let key = Key32::from_bytes([7; 32]);
        let (nonce, buf, tag) = sealed(&key, b"aad");
        let zero = vec![0u8; buf.len()];
        let refused = |key: &Key32, nonce: &[u8; 24], aad: &[u8], body: &[u8], tag: &[u8; 16]| {
            let mut b = body.to_vec();
            assert_eq!(
                aead::open_detached(key, nonce, aad, &mut b, tag),
                Err(CryptoError::Authentication)
            );
            assert_eq!(b, zero, "tampon non effacé après un refus");
        };
        for i in 0..buf.len() {
            let mut body = buf.clone();
            body[i] ^= 0x01;
            refused(&key, &nonce, b"aad", &body, &tag);
        }
        for i in 0..16 {
            let mut t = tag;
            t[i] ^= 0x80;
            refused(&key, &nonce, b"aad", &buf, &t);
        }
        let mut n = nonce;
        n[23] ^= 1;
        refused(&key, &n, b"aad", &buf, &tag);
        refused(&key, &nonce, b"aae", &buf, &tag);
        refused(&Key32::from_bytes([8; 32]), &nonce, b"aad", &buf, &tag);
    }

    /// Un tampon vide s'authentifie aussi (étendue nulle : étiquette seule).
    #[test]
    fn empty_buffer_is_authenticated() {
        let key = Key32::from_bytes([9; 32]);
        let mut rng = Generator::new(Counter(11)).unwrap();
        let nonce = aead::Nonce::random(&mut rng).unwrap();
        let bytes = *nonce.bytes();
        let tag = aead::seal_detached(&key, nonce, b"aad", &mut []).unwrap();
        assert_eq!(
            aead::open_detached(&key, &bytes, b"aad", &mut [], &tag),
            Ok(())
        );
        assert_eq!(
            aead::open_detached(&key, &bytes, b"autre", &mut [], &tag),
            Err(CryptoError::Authentication)
        );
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
