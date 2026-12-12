//! Signatures Ed25519 (RFC 8032), par `ed25519-dalek`, en vérification
//! stricte, sous séparation de domaine, et de forme hybride.
//!
//! - **Clé publique** : refusée si son encodage n'est pas canonique
//!   (RFC 8032, §5.1.3), si le point est de petit ordre ou s'il a une
//!   composante de torsion. Une clé honnête, `[s]B`, n'en a jamais.
//! - **Vérification** : `verify_strict` d'`ed25519-dalek` (refus de `S` non
//!   canonique, de `R` non canonique ou de petit ordre), équation sans
//!   cofacteur. Pas de vérification par lot.
//! - **Domaine** : le message signé est `"onyx.sign.v1\0" ‖ longueur de
//!   l'étiquette (u64, petit-boutiste) ‖ étiquette ‖ message`
//!   ([`signed_message`]) ; le préfixe fixe propre à Onyx sépare ces
//!   signatures de tout autre protocole qui encadrerait une chaîne de la
//!   même façon avec la même clé (relecture S-1). Une
//!   signature d'un usage ne vaut jamais pour un autre.
//! - **Hybride** : une signature n'est valide que si toutes ses moitiés le
//!   sont. La moitié post-quantique a sa place, mais aucune variante : aucune
//!   implantation Rust auditée n'existe à ce jour. Le type est vide, donc
//!   cette moitié est toujours absente, et le jour où un algorithme
//!   s'ajoutera, le compilateur exigera de le traiter partout.
//!
//! La clé secrète (`SigningKey`) s'efface à la libération, ne se copie pas
//! et ne s'imprime pas :
//!
//! ```compile_fail,E0599
//! # use onyx_crypto::{Key32, sign::SigningKey};
//! let k = SigningKey::from_seed(&Key32::from_bytes([0; 32]));
//! let copie = k.clone();
//! ```

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use curve25519_dalek::edwards::CompressedEdwardsY;

use crate::{CryptoError, Domain, Key32, scrub_stack};
#[cfg(feature = "random")]
use crate::{EntropySource, Generator};

/// Longueur d'une clé publique Ed25519.
pub const ED25519_PUBLIC_LEN: usize = 32;
/// Longueur d'une signature Ed25519.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Moitié post-quantique d'une clé publique : réservée, sans variante
/// (aucune implantation Rust auditée à ce jour ; cible envisagée :
/// SLH-DSA, FIPS 205).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostQuantumPublicKey {}

/// Moitié post-quantique d'une signature : réservée, sans variante.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostQuantumSignature {}

/// Clé publique de signature, validée : moitié Ed25519 canonique d'ordre
/// premier ; moitié post-quantique réservée.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    ed25519: ed25519_dalek::VerifyingKey,
    post_quantum: Option<PostQuantumPublicKey>,
}

/// Point canonique, d'ordre premier (ni petit ordre, ni torsion).
fn strict_key(
    bytes: &[u8; ED25519_PUBLIC_LEN],
) -> Result<ed25519_dalek::VerifyingKey, CryptoError> {
    let point = CompressedEdwardsY(*bytes)
        .decompress_rfc8032()
        .ok_or(CryptoError::InvalidKey)?;
    if point.is_small_order() || !point.is_torsion_free() {
        return Err(CryptoError::InvalidKey);
    }
    ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidKey)
}

impl PublicKey {
    /// Clé Ed25519 seule (moitié post-quantique absente) de ces octets.
    ///
    /// # Errors
    /// [`CryptoError::InvalidKey`] si l'encodage n'est pas canonique, n'est
    /// pas un point de la courbe, ou si le point est de petit ordre ou a une
    /// composante de torsion.
    pub fn from_ed25519(bytes: &[u8; ED25519_PUBLIC_LEN]) -> Result<Self, CryptoError> {
        Ok(Self {
            ed25519: strict_key(bytes)?,
            post_quantum: None,
        })
    }

    /// Octets de la moitié Ed25519.
    #[must_use]
    pub fn ed25519(&self) -> [u8; ED25519_PUBLIC_LEN] {
        self.ed25519.to_bytes()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey(ed25519 ")?;
        for byte in self.ed25519.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// Signature : moitié Ed25519 ; moitié post-quantique réservée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    ed25519: [u8; ED25519_SIGNATURE_LEN],
    post_quantum: Option<PostQuantumSignature>,
}

impl Signature {
    /// Signature Ed25519 seule, de ces octets (rien n'est vérifié ici).
    #[must_use]
    pub fn from_ed25519(bytes: [u8; ED25519_SIGNATURE_LEN]) -> Self {
        Self {
            ed25519: bytes,
            post_quantum: None,
        }
    }

    /// Octets de la moitié Ed25519.
    #[must_use]
    pub fn ed25519(&self) -> &[u8; ED25519_SIGNATURE_LEN] {
        &self.ed25519
    }
}

/// Clé secrète de signature, rangée sur le tas dès sa création (la
/// déplacer ne copie qu'un pointeur), effacée à la libération (`zeroize`
/// dans `ed25519-dalek`), ni `Clone` ni `Copy`.
pub struct SigningKey(Box<ed25519_dalek::SigningKey>);

impl SigningKey {
    /// Clé de cette graine de 32 octets (la clé secrète de la RFC 8032).
    #[must_use]
    pub fn from_seed(seed: &Key32) -> Self {
        let key = Self::boxed(seed);
        scrub_stack();
        key
    }

    /// Construction dans un cadre que [`scrub_stack`] réécrit.
    #[inline(never)]
    fn boxed(seed: &Key32) -> Self {
        Self(Box::new(ed25519_dalek::SigningKey::from_bytes(
            seed.expose(),
        )))
    }

    /// Clé tirée de `rng` (avec la fonctionnalité `random`).
    ///
    /// # Errors
    /// [`CryptoError::Random`] si la source d'entropie refuse ou échoue aux
    /// contrôles de santé.
    #[cfg(feature = "random")]
    pub fn random<S: EntropySource>(rng: &mut Generator<S>) -> Result<Self, CryptoError> {
        let seed = Key32::random(rng)?;
        Ok(Self::from_seed(&seed))
    }

    /// Clé publique.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            ed25519: self.0.verifying_key(),
            post_quantum: None,
        }
    }

    /// Signe `message` sous `domain`.
    #[must_use]
    pub fn sign(&self, domain: &Domain, message: &[u8]) -> Signature {
        self.sign_raw(&signed_message(domain, message))
    }

    fn sign_raw(&self, message: &[u8]) -> Signature {
        let signature = Signature::from_ed25519(self.signature_bytes(message));
        scrub_stack();
        signature
    }

    /// Signature dans un cadre que [`scrub_stack`] réécrit (clé étendue,
    /// nonce et scalaire secrets).
    #[inline(never)]
    fn signature_bytes(&self, message: &[u8]) -> [u8; ED25519_SIGNATURE_LEN] {
        use ed25519_dalek::Signer as _;
        self.0.sign(message).to_bytes()
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey(…)")
    }
}

/// Préfixe fixe de tout message signé par Onyx.
pub const SIGN_PREFIX: &[u8] = b"onyx.sign.v1\0";

/// Message réellement signé : `SIGN_PREFIX ‖ longueur de l'étiquette (u64,
/// petit-boutiste) ‖ étiquette ‖ message`.
#[must_use]
pub fn signed_message(domain: &Domain, message: &[u8]) -> Vec<u8> {
    let label = domain.label();
    let mut out = Vec::with_capacity(
        SIGN_PREFIX
            .len()
            .saturating_add(8)
            .saturating_add(label.len())
            .saturating_add(message.len()),
    );
    out.extend_from_slice(SIGN_PREFIX);
    out.extend_from_slice(&u64::try_from(label.len()).unwrap_or(u64::MAX).to_le_bytes());
    out.extend_from_slice(label);
    out.extend_from_slice(message);
    out
}

fn verify_raw(key: &PublicKey, message: &[u8], signature: &Signature) -> Result<(), CryptoError> {
    let classical = key
        .ed25519
        .verify_strict(
            message,
            &ed25519_dalek::Signature::from_bytes(&signature.ed25519),
        )
        .is_ok();
    // Toutes les moitiés présentes doivent être valides, et la clé et la
    // signature doivent avoir les mêmes moitiés.
    let quantum = match (key.post_quantum, signature.post_quantum) {
        (None, None) => true,
        (Some(k), _) => match k {},
        (None, Some(s)) => match s {},
    };
    if classical && quantum {
        Ok(())
    } else {
        Err(CryptoError::Signature)
    }
}

/// Vérifie `signature` de `message` sous `domain` par `key`.
///
/// # Errors
/// [`CryptoError::Signature`] si une moitié est fausse ou absente.
pub fn verify(
    key: &PublicKey,
    domain: &Domain,
    message: &[u8],
    signature: &Signature,
) -> Result<(), CryptoError> {
    verify_raw(key, &signed_message(domain, message), signature)
}

/// Signature Ed25519 nue, sans domaine, pour rejouer les vecteurs de la
/// RFC 8032 seulement.
#[cfg(test)]
#[must_use]
pub(crate) fn ed25519_sign_for_vectors(key: &SigningKey, message: &[u8]) -> Signature {
    key.sign_raw(message)
}

/// Vérification Ed25519 stricte nue, sans domaine, pour rejouer les
/// vecteurs de la RFC 8032 seulement.
///
/// # Errors
/// [`CryptoError::Signature`] si la signature est fausse.
#[cfg(test)]
pub(crate) fn ed25519_verify_for_vectors(
    key: &PublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), CryptoError> {
    verify_raw(key, message, signature)
}
