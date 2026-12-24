//! HKDF de RFC 5869 par `tls::hash::Prk` d'Onyx, et HMAC par
//! `tls::hash::HmacKey` : le calendrier de clés de `rustls` n'appelle que
//! ces quatre opérations.
//!
//! Onyx refuse une matière d'entrée vide (`Prk::extract`) et une clé
//! pseudo-aléatoire d'une autre longueur que l'empreinte (`Prk::from_okm`).
//! `rustls` 0.23.49 ne produit ni l'une ni l'autre (secret X25519 de 32
//! octets non nul, blocs de la longueur de l'empreinte). Si cela arrivait
//! quand même, rien n'est dérivé d'aucun secret : échec fermé.
//!
//! - `expand_slice` peut refuser : il refuse.
//! - `expand_block` et `hmac_sign` ne le peuvent pas (`rustls` les tient
//!   pour infaillibles, comme il arrête lui-même le processus sur une
//!   expansion refusée). Ils **arrêtent** donc le processus par une
//!   panique : sans clé pour `expand_block`, sous une clé d'une autre
//!   longueur que l'empreinte pour `hmac_sign`. Toute valeur rendue à la
//!   place (bloc vide, étiquette d'une clé vide, constante) serait
//!   calculable par le pair : jusqu'en 0.17.0, un bloc vide puis le HMAC
//!   d'une clé vide, soit un `Finished` que n'importe qui signe (audit du
//!   2026-12-24, O1 ; non atteignable alors, mais par les seuls invariants
//!   de `rustls`).
//!
//! **À retracer à chaque changement de version de `rustls`.** Que ces deux
//! arrêts soient hors d'atteinte d'un pair a été établi par la lecture de
//! `rustls` 0.23.49 (`src/tls13/key_schedule.rs`) : `expand_block` n'a
//! qu'un site d'appel (`hkdf_expand_label_block`, ligne 907), `hmac_sign`
//! qu'un aussi (`sign_verify_data`, ligne 807 : `Finished` et binder), et
//! les clés qui y arrivent sont des blocs de la longueur de l'empreinte
//! parce que : TLS 1.3 seul, X25519 seul (secret de 32 octets, nul
//! refusé), aucun PSK externe, et une reprise dont le PSK sort lui-même
//! d'`expand_block` de la même empreinte (et que `rustls` désactive sans
//! `std`). La liste complète est dans la conception (N14) ; elle est à
//! refaire, pas à supposer, quand l'épingle de `Cargo.toml` bouge.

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
        let key = key.as_ref();
        if key.len() != self.0.output_len() {
            stop("clé de HMAC d'une autre longueur que l'empreinte");
        }
        Tag::new(HmacKey::new(self.0, key).sign(&[message]).as_bytes())
    }
}

/// Arrêt du processus là où le trait de `rustls` ne laisse pas refuser
/// (voir le module) : mieux vaut plus de connexion qu'une clé ou une
/// étiquette que le pair sait calculer.
#[expect(
    clippy::panic,
    reason = "seul échec fermé possible dans une fonction que rustls tient pour infaillible"
)]
fn stop(why: &str) -> ! {
    panic!("onyx-rustls : {why}");
}

fn expander(algorithm: HashAlgorithm, prk: Option<Prk>) -> Box<dyn HkdfExpander> {
    Box::new(Expander { algorithm, prk })
}

/// Expansion depuis une clé pseudo-aléatoire ; sans clé (refusée par
/// Onyx), `expand_slice` refuse et `expand_block` arrête le processus.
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
            _ => stop("HKDF sans clé : aucun bloc à rendre"),
        };
        block.zeroize();
        out
    }

    fn hash_len(&self) -> usize {
        self.algorithm.output_len()
    }
}
