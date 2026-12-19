//! HKDF de RFC 5869 par `tls::hash::Prk` d'Onyx, et HMAC par
//! `tls::hash::HmacKey` : le calendrier de clés de `rustls` n'appelle que
//! ces quatre opérations.
//!
//! Onyx refuse une matière d'entrée vide (`Prk::extract`) et une clé
//! pseudo-aléatoire d'une autre longueur que l'empreinte (`Prk::from_okm`).
//! `rustls` ne produit jamais ni l'une ni l'autre ; si cela arrivait,
//! l'expansion refuserait, et `rustls` s'arrêterait (il tient l'expansion
//! pour infaillible) plutôt que de dériver une clé d'aucun secret : échec
//! fermé.

use alloc::boxed::Box;

use onyx_crypto::tls::hash::{HashAlgorithm, HmacKey, MAX_HASH_LEN, Prk};
use rustls::crypto::hmac::Tag;
use rustls::crypto::tls13::{self, HkdfExpander, OkmBlock, OutputLengthError};
use zeroize::Zeroize;

pub(crate) struct Hkdf(HashAlgorithm);

pub(crate) static HKDF_SHA256: Hkdf = Hkdf(HashAlgorithm::Sha256);
pub(crate) static HKDF_SHA384: Hkdf = Hkdf(HashAlgorithm::Sha384);

impl tls13::Hkdf for Hkdf {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        // Sel absent : des zéros de la longueur de l'empreinte, ce que
        // `Prk` fait d'un sel vide (RFC 5869, § 2.2).
        expander(
            self.0,
            Some(Prk::extract_from_zero_ikm(self.0, salt.unwrap_or(&[]))),
        )
    }

    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        expander(
            self.0,
            Prk::extract(self.0, salt.unwrap_or(&[]), secret).ok(),
        )
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        expander(self.0, Prk::from_okm(self.0, okm.as_ref()).ok())
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> Tag {
        Tag::new(
            HmacKey::new(self.0, key.as_ref())
                .sign(&[message])
                .as_bytes(),
        )
    }
}

fn expander(algorithm: HashAlgorithm, prk: Option<Prk>) -> Box<dyn HkdfExpander> {
    Box::new(Expander { algorithm, prk })
}

/// Expansion depuis une clé pseudo-aléatoire ; sans clé (refusée par
/// Onyx), toute expansion refuse.
struct Expander {
    algorithm: HashAlgorithm,
    prk: Option<Prk>,
}

impl HkdfExpander for Expander {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        match &self.prk {
            Some(prk) => prk.expand(info, output).map_err(|_| OutputLengthError),
            None => Err(OutputLengthError),
        }
    }

    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        let mut block = [0u8; MAX_HASH_LEN];
        let len = self.algorithm.output_len();
        let expanded = match (&self.prk, block.get_mut(..len)) {
            (Some(prk), Some(out)) => prk.expand(info, out).is_ok(),
            _ => false,
        };
        let out = match block.get(..len) {
            Some(okm) if expanded => OkmBlock::new(okm),
            // Bloc vide : l'expandeur qu'on en ferait refuse à son tour.
            _ => OkmBlock::new(&[]),
        };
        block.zeroize();
        out
    }

    fn hash_len(&self) -> usize {
        self.algorithm.output_len()
    }
}
