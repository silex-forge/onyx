//! Onyx pour `rustls` : un fournisseur cryptographique (`CryptoProvider`)
//! de **TLS 1.3 seulement** qui n'expose que les primitives d'Onyx
//! (fonctionnalité `tls` d'`onyx-crypto`), `no_std` + `alloc`.
//!
//! | Rôle dans `rustls` | Primitive d'Onyx |
//! |---|---|
//! | suites `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` | `tls::record` (nonce `iv ⊕ numéro`, numéro attendu seulement), `tls::hash`, HKDF de `tls::hash::Prk` |
//! | groupe d'échange de clés `x25519` | `tls::kx::X25519Secret` (secret nul refusé) |
//! | vérification des signatures (certificats par `rustls-webpki`, `CertificateVerify`) | `tls::verify::verify_signature` : ECDSA P-256 et P-384, Ed25519, RSA PKCS#1 v1.5 et RSA-PSS de 2 048 à 8 192 bits |
//! | aléa (`SecureRandom`) | `rng::Generator`, réensemencé à chaque tirage depuis la source de l'appelant |
//! | clés privées (`KeyProvider`) | **aucune** : Onyx ne signe ni ECDSA ni RSA ; le fournisseur sert un client sans certificat |
//!
//! Rien d'autre n'entre : ni TLS 1.2, ni autre groupe, ni autre suite.
//! `rustls` reste responsable du protocole (machine à états, transcription,
//! calendrier de clés, enregistrements) ; Onyx fait la cryptographie.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # #[derive(Debug)] struct Systeme;
//! # impl onyx_rustls::SharedEntropy for Systeme {
//! #     fn fill(&self, _: &mut [u8]) -> Result<(), onyx_crypto::RandomError> { todo!() }
//! # }
//! static ENTROPIE: Systeme = Systeme; // le générateur du système
//! let provider = Arc::new(onyx_rustls::provider(&ENTROPIE));
//! # let _ = provider;
//! ```
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod aead;
mod hash;
mod hkdf;
mod kx;
mod rand;
mod verify;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use onyx_crypto::{EntropySource, RandomError};
use rustls::crypto::{CryptoProvider, KeyProvider};
use rustls::pki_types::PrivateKeyDer;
use rustls::{CipherSuite, CipherSuiteCommon, SupportedCipherSuite, Tls13CipherSuite};

pub use verify::SUPPORTED_SIG_ALGS;

/// Source d'entropie partagée, que le fournisseur garde pour toute la vie
/// du processus : `fill` remplit tout `out` ou refuse. Chaque tirage passe
/// par un `Generator` d'Onyx neuf, réensemencé depuis elle : aucune de ses
/// réponses ne sort telle quelle.
///
/// # Exigence : un générateur cryptographique, pas une source brute
///
/// **Toute la sécurité de TLS repose sur qui implémente ce trait.** Le
/// fournisseur ne garde aucun état d'un tirage à l'autre (`rustls` veut une
/// référence partagée, et Onyx n'a ni verrou ni `unsafe`) : un aléa de
/// poignée de main ou une clé X25519 ne dépend que des 64 octets que la
/// source vient de rendre (deux graines de 32) et du numéro du générateur,
/// un compteur du processus qui repart de zéro à chaque démarrage et
/// n'ajoute rien contre un attaquant. Rien ne s'accumule : **la force d'un
/// tirage est celle de la source à cet instant**, ni plus ni moins.
///
/// `fill` doit donc rendre la sortie d'un générateur cryptographique,
/// c'est-à-dire des octets :
///
/// - **imprévisibles** pour qui a vu toutes les réponses précédentes (les
///   aléas de TLS sont publics), avec une force au moins égale à celle
///   qu'on attend de la connexion : X25519 et les suites à clé de 128 bits
///   visent 128 bits, c'est le seuil ; une source moins forte abaisse
///   d'autant toutes les connexions ;
/// - **jamais rejoués**, ni après un redémarrage, ni après un clonage ou la
///   restauration d'un instantané, ni entre deux fils ;
/// - ou **un refus** : jamais de repli sur une horloge, un compteur ou une
///   graine fixe.
///
/// Une source physique brute (gigue, bruit d'un capteur), un générateur
/// non cryptographique ou une suite périodique ne conviennent pas. Onyx ne
/// peut pas le vérifier : ses contrôles de santé n'arrêtent qu'une source
/// en panne franche (constante, ou deux réponses égales de suite ; voir
/// `onyx_crypto::rng`). Devant une source périodique, deux tirages d'un
/// même processus diffèrent encore (le numéro du générateur), mais un
/// processus relancé les rejoue tous.
///
/// # Ce qui est conforme, ce qui est toléré
///
/// *Conforme* : un générateur **persistant** du système, ensemencé par
/// plusieurs sources mêlées et qui refuse tant qu'il n'est pas ensemencé
/// (ce qu'il doit être est écrit dans la conception d'Onyx, N14). Silex
/// n'en a pas encore.
///
/// *Toléré faute de mieux, pas conforme* : l'instruction `RDRAND` seule, ce
/// que fait aujourd'hui la sonde d'essai de l'assemblage. D'après le guide
/// d'Intel (« Digital Random Number Generator (DRNG) Software
/// Implementation Guide », révision 2.1, § 3.2.3, relu le 2026-12-24),
/// `RDRAND` rend la sortie d'un `CTR_DRBG` de la SP 800-90A sur AES,
/// réensemencé par le matériel au plus tard tous les 511 blocs de 128
/// bits : c'est bien un générateur cryptographique, et non une source
/// brute. Mais sa force en bits n'est **pas vérifiée** ici (la taille de
/// clé de ce `CTR_DRBG` n'est pas dans les passages relus, et dépend de la
/// génération du processeur), il n'est pas vérifiable, et il est seul :
/// une faiblesse ou une panne silencieuse de `RDRAND` est alors celle de
/// toutes les clés de TLS. À ne pas livrer tel quel derrière un client
/// HTTPS.
pub trait SharedEntropy: Send + Sync + fmt::Debug {
    /// Remplit `out` entièrement, ou refuse.
    ///
    /// # Errors
    /// [`RandomError`] si la source ne peut pas fournir.
    fn fill(&self, out: &mut [u8]) -> Result<(), RandomError>;
}

/// Adaptateur : une `SharedEntropy` vue comme l'`EntropySource` d'un
/// générateur d'Onyx.
pub(crate) struct Source(pub(crate) &'static dyn SharedEntropy);

impl EntropySource for Source {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        self.0.fill(out)
    }
}

/// `TLS_AES_128_GCM_SHA256` (RFC 8446, B.4).
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            hash_provider: &hash::SHA256,
            // RFC 8446, § 5.5 : 2^24,5 enregistrements pleins sous une clé
            // AES-GCM ; la clé change avant.
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &hkdf::HKDF_SHA256,
        aead_alg: &aead::AES_128_GCM,
        quic: None,
    });

/// `TLS_AES_256_GCM_SHA384` (RFC 8446, B.4).
pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
            hash_provider: &hash::SHA384,
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &hkdf::HKDF_SHA384,
        aead_alg: &aead::AES_256_GCM,
        quic: None,
    });

/// `TLS_CHACHA20_POLY1305_SHA256` (RFC 8446, B.4).
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &hash::SHA256,
            // RFC 8446, § 5.5 : pas de limite pratique pour ChaCha20-Poly1305
            // (le numéro, sur 64 bits, s'épuise avant ; Onyx refuse alors).
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &hkdf::HKDF_SHA256,
        aead_alg: &aead::CHACHA20_POLY1305,
        quic: None,
    });

/// Les trois suites, dans l'ordre de préférence d'Onyx.
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS13_CHACHA20_POLY1305_SHA256,
    TLS13_AES_256_GCM_SHA384,
    TLS13_AES_128_GCM_SHA256,
];

/// Fournisseur d'Onyx : les trois suites, X25519, la vérification des
/// signatures d'Onyx, l'aléa tiré de `entropy`, et aucune clé privée.
///
/// Le groupe X25519 et l'aléa gardent `entropy` : ils sont alloués une fois
/// par appel et vivent jusqu'à la fin du processus (`rustls` les veut
/// `'static`). **Chaque appel perd donc 32 octets pour de bon** (deux
/// `Box::leak` de 16 octets, voulus : sans `std` ni `unsafe`, rien d'autre
/// ne donne une référence `'static` à une valeur née à l'exécution ; Miri
/// les signale comme des fuites). Appeler `provider` une fois par
/// processus, et partager le résultat (`Arc<CryptoProvider>`).
#[must_use]
pub fn provider(entropy: &'static dyn SharedEntropy) -> CryptoProvider {
    let kx: &'static kx::X25519 = Box::leak(Box::new(kx::X25519(entropy)));
    let random: &'static rand::Random = Box::leak(Box::new(rand::Random(entropy)));
    CryptoProvider {
        cipher_suites: ALL_CIPHER_SUITES.to_vec(),
        kx_groups: Vec::from([kx as &'static dyn rustls::crypto::SupportedKxGroup]),
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: random,
        key_provider: &NoPrivateKeys,
    }
}

/// Aucune clé privée : Onyx ne signe ni ECDSA ni RSA, et son Ed25519 signe
/// sous domaine seulement. Un serveur, ou un client à certificat, apporte
/// son propre signataire (`rustls::sign::CertifiedKey`).
#[derive(Debug)]
struct NoPrivateKeys;

impl KeyProvider for NoPrivateKeys {
    fn load_private_key(
        &self,
        _key_der: PrivateKeyDer<'static>,
    ) -> Result<alloc::sync::Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        Err(rustls::Error::General(
            "onyx-rustls : vérification seulement, aucune clé privée".into(),
        ))
    }
}
