//! Vérification des signatures de TLS 1.3 et des certificats X.509 :
//! **vérification seulement**, sur des données publiques (clé, message,
//! signature). Onyx ne signe ni ne déchiffre en RSA (RUSTSEC-2023-0071, le
//! canal temporel « Marvin » du déchiffrement de `rsa`, ne s'applique pas à
//! la vérification).
//!
//! | Schéma | Clé publique attendue | Signature attendue |
//! |---|---|---|
//! | ECDSA P-256 / P-384, SHA-256 ou SHA-384 | point SEC1 non compressé (`04 ‖ x ‖ y`) seulement | DER (`SEQUENCE { r, s }`), stricte |
//! | Ed25519 | 32 octets ; refusée si non canonique, de petit ordre ou à torsion | 64 octets ; vérification stricte |
//! | RSA PKCS#1 v1.5, SHA-256/384/512 | `RSAPublicKey` DER (RFC 8017, A.1.1) | `k` octets, `k` la taille du module |
//! | RSA-PSS, SHA-256/384/512, MGF1 de même empreinte, sel de la longueur de l'empreinte (RFC 8446, § 4.2.3) | idem | idem |
//!
//! Clés RSA : module de [`RSA_MIN_BITS`] à [`RSA_MAX_BITS`] bits, exposant
//! impair d'au moins 3 (et au plus 2³³ − 1, borne de `rsa`). Une clé plus
//! courte est refusée (`InvalidKey`) quel que soit le certificat : 1 024
//! bits ne protègent plus rien.
//!
//! ```
//! use onyx_crypto::tls::verify::{verify_signature, SignatureScheme};
//! use onyx_crypto::CryptoError;
//! // Une clé RSA de 1 024 bits (vecteur de test) est refusée avant tout calcul.
//! let short = [0x30, 0x81, 0x89, 0x02, 0x81, 0x81, 0x00];
//! assert_eq!(
//!     verify_signature(SignatureScheme::RsaPssSha256, &short, b"m", &[0; 128]),
//!     Err(CryptoError::InvalidKey)
//! );
//! ```

use ecdsa::signature::hazmat::PrehashVerifier;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::signature::Verifier;
use rsa::traits::PublicKeyParts;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::CryptoError;
use crate::sign::{self, PublicKey, Signature};

/// Plus petit module RSA accepté, en bits.
pub const RSA_MIN_BITS: u32 = 2048;
/// Plus grand module RSA accepté, en bits (borne de coût d'une
/// vérification).
pub const RSA_MAX_BITS: u32 = 8192;

/// Schéma de signature (noms de RFC 8446, § 4.2.3, et des algorithmes de
/// `rustls-webpki`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureScheme {
    /// ECDSA sur P-256, SHA-256 (`ecdsa_secp256r1_sha256`).
    EcdsaP256Sha256,
    /// ECDSA sur P-256, SHA-384 (certificats seulement).
    EcdsaP256Sha384,
    /// ECDSA sur P-384, SHA-256 (certificats seulement).
    EcdsaP384Sha256,
    /// ECDSA sur P-384, SHA-384 (`ecdsa_secp384r1_sha384`).
    EcdsaP384Sha384,
    /// Ed25519 (`ed25519`).
    Ed25519,
    /// RSA PKCS#1 v1.5, SHA-256 (certificats seulement en TLS 1.3).
    RsaPkcs1Sha256,
    /// RSA PKCS#1 v1.5, SHA-384.
    RsaPkcs1Sha384,
    /// RSA PKCS#1 v1.5, SHA-512.
    RsaPkcs1Sha512,
    /// RSA-PSS, SHA-256 (`rsa_pss_rsae_sha256`).
    RsaPssSha256,
    /// RSA-PSS, SHA-384 (`rsa_pss_rsae_sha384`).
    RsaPssSha384,
    /// RSA-PSS, SHA-512 (`rsa_pss_rsae_sha512`).
    RsaPssSha512,
}

/// Vérifie `signature` de `message` par `public_key` selon `scheme`.
///
/// # Errors
/// [`CryptoError::InvalidKey`] si la clé est illisible ou refusée (point
/// hors courbe ou neutre, Ed25519 de petit ordre, RSA hors de 2 048 à 8 192
/// bits ou d'exposant pair ou inférieur à 3) ; [`CryptoError::Signature`]
/// si la signature est mal encodée ou fausse.
pub fn verify_signature(
    scheme: SignatureScheme,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    match scheme {
        SignatureScheme::EcdsaP256Sha256 => {
            ecdsa_p256(public_key, &Sha256::digest(message), signature)
        }
        SignatureScheme::EcdsaP256Sha384 => {
            ecdsa_p256(public_key, &Sha384::digest(message), signature)
        }
        SignatureScheme::EcdsaP384Sha256 => {
            ecdsa_p384(public_key, &Sha256::digest(message), signature)
        }
        SignatureScheme::EcdsaP384Sha384 => {
            ecdsa_p384(public_key, &Sha384::digest(message), signature)
        }
        SignatureScheme::Ed25519 => ed25519_verify(public_key, message, signature),
        SignatureScheme::RsaPkcs1Sha256 => {
            rsa_verify::<rsa::pkcs1v15::VerifyingKey<Sha256>, _>(public_key, message, signature)
        }
        SignatureScheme::RsaPkcs1Sha384 => {
            rsa_verify::<rsa::pkcs1v15::VerifyingKey<Sha384>, _>(public_key, message, signature)
        }
        SignatureScheme::RsaPkcs1Sha512 => {
            rsa_verify::<rsa::pkcs1v15::VerifyingKey<Sha512>, _>(public_key, message, signature)
        }
        SignatureScheme::RsaPssSha256 => {
            rsa_verify::<rsa::pss::VerifyingKey<Sha256>, _>(public_key, message, signature)
        }
        SignatureScheme::RsaPssSha384 => {
            rsa_verify::<rsa::pss::VerifyingKey<Sha384>, _>(public_key, message, signature)
        }
        SignatureScheme::RsaPssSha512 => {
            rsa_verify::<rsa::pss::VerifyingKey<Sha512>, _>(public_key, message, signature)
        }
    }
}

/// Octet de forme d'un point non compressé (SEC 1, § 2.3.3).
const SEC1_UNCOMPRESSED: u8 = 0x04;

/// La clé d'un certificat sous sa forme non compressée seulement
/// (`04 ‖ x ‖ y`), la seule que la RFC 5480 (§ 2.2) impose de savoir
/// lire. `p256` et `p384` liraient aussi les formes
/// compressée (`02`, `03`) et compacte (`05`) : refusées ici, pour qu'une
/// clé n'ait qu'un encodage accepté. La longueur est jugée ensuite par
/// `from_sec1_bytes`, comme l'appartenance à la courbe et le refus de
/// l'identité.
fn uncompressed(public_key: &[u8]) -> Result<&[u8], CryptoError> {
    if public_key.first() != Some(&SEC1_UNCOMPRESSED) {
        return Err(CryptoError::InvalidKey);
    }
    Ok(public_key)
}

/// ECDSA sur P-256, sur l'empreinte `prehash` déjà calculée, signature DER.
/// Un `s` haut est accepté (FIPS 186-5 ne le refuse pas, et TLS ne se sert
/// pas d'une signature comme d'un identifiant).
fn ecdsa_p256(public_key: &[u8], prehash: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(uncompressed(public_key)?)
        .map_err(|_| CryptoError::InvalidKey)?;
    let signature = ecdsa::Signature::<p256::NistP256>::from_der(signature)
        .map_err(|_| CryptoError::Signature)?;
    key.verify_prehash(prehash, &signature)
        .map_err(|_| CryptoError::Signature)
}

/// ECDSA sur P-384, de même.
fn ecdsa_p384(public_key: &[u8], prehash: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(uncompressed(public_key)?)
        .map_err(|_| CryptoError::InvalidKey)?;
    let signature = ecdsa::Signature::<p384::NistP384>::from_der(signature)
        .map_err(|_| CryptoError::Signature)?;
    key.verify_prehash(prehash, &signature)
        .map_err(|_| CryptoError::Signature)
}

/// Ed25519 strict, sans domaine : le message est celui du protocole.
fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    let key: &[u8; sign::ED25519_PUBLIC_LEN] =
        public_key.try_into().map_err(|_| CryptoError::InvalidKey)?;
    let key = PublicKey::from_ed25519(key)?;
    let signature: [u8; sign::ED25519_SIGNATURE_LEN] =
        signature.try_into().map_err(|_| CryptoError::Signature)?;
    sign::verify_raw(&key, message, &Signature::from_ed25519(signature))
}

/// Clé RSA bornée : 2 048 à 8 192 bits ; exposant impair d'au moins 3
/// (contrôlé par `rsa`).
fn rsa_key(public_key: &[u8]) -> Result<rsa::PublicKey, CryptoError> {
    let key = rsa::PublicKey::from_pkcs1_der(public_key).map_err(|_| CryptoError::InvalidKey)?;
    // L'exposant (impair, de 3 à 2³³ − 1) est déjà vérifié par `rsa` à la
    // lecture ; la taille du module est la politique d'Onyx.
    let bits = key.n().bit_width_vartime();
    if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
        return Err(CryptoError::InvalidKey);
    }
    Ok(key)
}

/// RSA (PKCS#1 v1.5 ou PSS selon `V`) ; la signature doit avoir la taille
/// du module.
fn rsa_verify<V, S>(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError>
where
    V: From<rsa::PublicKey> + Verifier<S>,
    S: for<'a> TryFrom<&'a [u8]>,
{
    let key = rsa_key(public_key)?;
    if signature.len() != key.size() {
        return Err(CryptoError::Signature);
    }
    let signature = S::try_from(signature).map_err(|_| CryptoError::Signature)?;
    V::from(key)
        .verify(message, &signature)
        .map_err(|_| CryptoError::Signature)
}
