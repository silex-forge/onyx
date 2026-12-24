//! SHA-256 et SHA-384 (FIPS 180-4), HMAC (RFC 2104) et HKDF (RFC 5869) sur
//! les deux : la transcription et le calendrier de clés de TLS 1.3 (RFC
//! 8446, § 4.4.1 et § 7.1).
//!
//! L'empreinte de la transcription n'est pas secrète : [`Transcript`] se
//! clone (la poignée de main en prend des instantanés). Les clés le sont :
//! [`HmacKey`] et [`Prk`] vivent sur le tas, s'effacent à la libération, ne
//! se copient ni ne s'impriment, et tout calcul qui les touche tourne dans
//! le cadre que `scrubbed` réécrit ensuite. Une étiquette HMAC
//! ([`MacTag`]) n'est pas une empreinte : elle ne se compare pas par `==`
//! (temps variable), ne se copie pas et ne s'imprime pas ; pour vérifier,
//! [`HmacKey::verify`].
//!
//! HKDF est ici celle de la RFC 5869, telle que TLS l'emploie, **sans**
//! l'encadrement ni le domaine de `hkdf_sha512` (famille `kdf`) : les étiquettes
//! sont celles du protocole (`HkdfLabel`, § 7.1), que la pile TLS
//! construit. Une extraction sans aucun octet de matière d'entrée existe
//! (`Derive-Secret` part de zéros de la longueur de l'empreinte), sous un
//! nom qui le dit : [`Prk::extract_from_zero_ikm`].

use core::fmt;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest as _, Sha256, Sha384};

use crate::secret::scrubbed;
use crate::{CryptoError, SecretBytes};

/// Plus longue empreinte (SHA-384).
pub const MAX_HASH_LEN: usize = 48;

/// Empreinte d'une suite de TLS 1.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgorithm {
    /// SHA-256 (`TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`).
    Sha256,
    /// SHA-384 (`TLS_AES_256_GCM_SHA384`).
    Sha384,
}

impl HashAlgorithm {
    /// Longueur de l'empreinte, et de la clé de HKDF.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }
}

/// Empreinte de 32 ou 48 octets, publique : comparable et copiable. Une
/// étiquette HMAC est un [`MacTag`], qui ne l'est pas.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Digest {
    bytes: [u8; MAX_HASH_LEN],
    len: usize,
}

impl Digest {
    fn from_slice(bytes: &[u8]) -> Self {
        let mut out = Self {
            bytes: [0; MAX_HASH_LEN],
            len: bytes.len().min(MAX_HASH_LEN),
        };
        for (o, b) in out.bytes.iter_mut().zip(bytes) {
            *o = *b;
        }
        out
    }

    /// Octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Digest(")?;
        for byte in self.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// Étiquette HMAC de 32 ou 48 octets (le `Finished` de TLS 1.3).
///
/// Ni `PartialEq` ni `Eq` : `==` s'arrêterait au premier octet différent,
/// et sa durée dirait combien d'octets d'une étiquette devinée sont justes.
/// Vérifier une étiquette reçue se fait par [`HmacKey::verify`], à temps
/// constant. Ni `Clone` ni `Copy`, et `Debug` muet : rien ne la duplique ni
/// ne l'imprime à l'insu de l'appelant. Elle n'est **pas** effacée à la
/// libération : c'est une valeur destinée à être émise ; un secret se
/// dérive par [`Prk::expand_to_secret`], pas par HMAC.
///
/// ```compile_fail,E0369
/// use onyx_crypto::tls::hash::{HashAlgorithm, HmacKey};
/// let key = HmacKey::new(HashAlgorithm::Sha256, &[7; 32]);
/// let equal = key.sign(&[b"m"]) == key.sign(&[b"m"]);
/// ```
pub struct MacTag {
    bytes: [u8; MAX_HASH_LEN],
    len: usize,
}

impl MacTag {
    fn from_slice(bytes: &[u8]) -> Self {
        let Digest { bytes, len } = Digest::from_slice(bytes);
        Self { bytes, len }
    }

    /// Octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

impl fmt::Debug for MacTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacTag(…)")
    }
}

/// Empreinte de `data`.
#[must_use]
pub fn hash(algorithm: HashAlgorithm, data: &[u8]) -> Digest {
    match algorithm {
        HashAlgorithm::Sha256 => Digest::from_slice(&Sha256::digest(data)),
        HashAlgorithm::Sha384 => Digest::from_slice(&Sha384::digest(data)),
    }
}

/// Empreinte en flux de la transcription : `update`, instantanés
/// ([`Transcript::current`]) et fin.
#[derive(Clone)]
pub struct Transcript(State);

#[derive(Clone)]
enum State {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    /// Transcription vide.
    #[must_use]
    pub fn new(algorithm: HashAlgorithm) -> Self {
        Self(match algorithm {
            HashAlgorithm::Sha256 => State::Sha256(Sha256::new()),
            HashAlgorithm::Sha384 => State::Sha384(Sha384::new()),
        })
    }

    /// Algorithme.
    #[must_use]
    pub fn algorithm(&self) -> HashAlgorithm {
        match self.0 {
            State::Sha256(_) => HashAlgorithm::Sha256,
            State::Sha384(_) => HashAlgorithm::Sha384,
        }
    }

    /// Ajoute `data`.
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.0 {
            State::Sha256(h) => h.update(data),
            State::Sha384(h) => h.update(data),
        }
    }

    /// Empreinte de ce qui a été ajouté jusqu'ici ; la transcription
    /// continue.
    #[must_use]
    pub fn current(&self) -> Digest {
        self.clone().finish()
    }

    /// Empreinte finale.
    #[must_use]
    pub fn finish(self) -> Digest {
        match self.0 {
            State::Sha256(h) => Digest::from_slice(&h.finalize()),
            State::Sha384(h) => Digest::from_slice(&h.finalize()),
        }
    }
}

impl fmt::Debug for Transcript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Transcript({:?})", self.algorithm())
    }
}

/// HMAC sous `key`, après la concaténation de `parts`.
fn mac<M: Mac + KeyInit>(key: &[u8], parts: &[&[u8]]) -> M {
    // HMAC accepte une clé de toute longueur : `new_from_slice` ne refuse
    // jamais ; le repli (clé vide) n'est pas atteignable.
    let mut mac = <M as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| <M as KeyInit>::new(&Default::default()));
    for part in parts {
        mac.update(part);
    }
    mac
}

/// Étiquette HMAC de la concaténation de `parts` sous `key`.
fn hmac(algorithm: HashAlgorithm, key: &[u8], parts: &[&[u8]]) -> MacTag {
    match algorithm {
        HashAlgorithm::Sha256 => {
            MacTag::from_slice(&mac::<Hmac<Sha256>>(key, parts).finalize().into_bytes())
        }
        HashAlgorithm::Sha384 => {
            MacTag::from_slice(&mac::<Hmac<Sha384>>(key, parts).finalize().into_bytes())
        }
    }
}

/// Clé de HMAC, secrète : sur le tas, effacée à la libération.
pub struct HmacKey {
    algorithm: HashAlgorithm,
    key: SecretBytes,
}

impl HmacKey {
    /// Clé de ces octets (copiés).
    #[must_use]
    pub fn new(algorithm: HashAlgorithm, key: &[u8]) -> Self {
        Self {
            algorithm,
            key: SecretBytes::copy_of(key),
        }
    }

    /// Étiquette de la concaténation de `parts` (le `Finished` de TLS 1.3 :
    /// publique une fois émise). Pour vérifier une étiquette reçue :
    /// [`HmacKey::verify`], jamais une comparaison de [`MacTag::as_bytes`].
    #[must_use]
    pub fn sign(&self, parts: &[&[u8]]) -> MacTag {
        scrubbed(|| hmac(self.algorithm, self.key.expose(), parts))
    }

    /// Vérifie `tag`, entière, à temps constant.
    ///
    /// # Errors
    /// [`CryptoError::Authentication`] si l'étiquette est fausse ou n'a
    /// pas la longueur de l'empreinte.
    pub fn verify(&self, parts: &[&[u8]], tag: &[u8]) -> Result<(), CryptoError> {
        let key = self.key.expose();
        scrubbed(|| match self.algorithm {
            HashAlgorithm::Sha256 => mac::<Hmac<Sha256>>(key, parts).verify_slice(tag),
            HashAlgorithm::Sha384 => mac::<Hmac<Sha384>>(key, parts).verify_slice(tag),
        })
        .map_err(|_| CryptoError::Authentication)
    }
}

impl fmt::Debug for HmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HmacKey({:?}, …)", self.algorithm)
    }
}

/// Clé pseudo-aléatoire de HKDF (sortie de l'extraction, ou secret de TLS
/// prêt à l'expansion), secrète : sur le tas, effacée à la libération.
pub struct Prk {
    algorithm: HashAlgorithm,
    key: SecretBytes,
}

impl Prk {
    /// HKDF-Extract(`salt`, `ikm`) ; un sel vide vaut des zéros (RFC 5869,
    /// § 2.2).
    ///
    /// # Errors
    /// [`CryptoError::EmptyKeyMaterial`] si `ikm` est vide : employer
    /// [`Prk::extract_from_zero_ikm`] quand le protocole le veut.
    pub fn extract(algorithm: HashAlgorithm, salt: &[u8], ikm: &[u8]) -> Result<Self, CryptoError> {
        if ikm.is_empty() {
            return Err(CryptoError::EmptyKeyMaterial);
        }
        Ok(Self::extract_raw(algorithm, salt, ikm))
    }

    /// HKDF-Extract(`salt`, zéros de la longueur de l'empreinte) : le
    /// secret de départ de TLS 1.3 sans PSK, et le secret maître (§ 7.1).
    #[must_use]
    pub fn extract_from_zero_ikm(algorithm: HashAlgorithm, salt: &[u8]) -> Self {
        let zeros = [0u8; MAX_HASH_LEN];
        let ikm = zeros.get(..algorithm.output_len()).unwrap_or(&zeros);
        Self::extract_raw(algorithm, salt, ikm)
    }

    fn extract_raw(algorithm: HashAlgorithm, salt: &[u8], ikm: &[u8]) -> Self {
        // HKDF-Extract = HMAC(sel, IKM), le sel complété de zéros jusqu'à
        // la longueur de l'empreinte quand il est vide.
        let zeros = [0u8; MAX_HASH_LEN];
        let salt = if salt.is_empty() {
            zeros.get(..algorithm.output_len()).unwrap_or(&zeros)
        } else {
            salt
        };
        let mut key = SecretBytes::new(alloc::vec![0u8; algorithm.output_len()]);
        // Seul endroit où un `MacTag` porte un secret (HKDF-Extract est un
        // HMAC), en exception à la règle écrite sur le type : il ne sort
        // pas d'ici, est copié dans la clé du tas, effacé à la main, et
        // son cadre est balayé.
        scrubbed(|| {
            let mut prk = hmac(algorithm, salt, &[ikm]);
            for (k, p) in key.expose_mut().iter_mut().zip(prk.as_bytes()) {
                *k = *p;
            }
            zeroize::Zeroize::zeroize(&mut prk.bytes);
        });
        Self { algorithm, key }
    }

    /// Clé pseudo-aléatoire de ces octets (un secret de TLS déjà dérivé),
    /// de la longueur de l'empreinte.
    ///
    /// # Errors
    /// [`CryptoError::Length`] si `okm` n'a pas la longueur de l'empreinte.
    pub fn from_okm(algorithm: HashAlgorithm, okm: &[u8]) -> Result<Self, CryptoError> {
        if okm.len() != algorithm.output_len() {
            return Err(CryptoError::Length);
        }
        Ok(Self {
            algorithm,
            key: SecretBytes::copy_of(okm),
        })
    }

    /// Algorithme.
    #[must_use]
    pub fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }

    /// HKDF-Expand(PRK, concaténation de `info`, `out.len()`), dans `out`.
    ///
    /// # Errors
    /// [`CryptoError::Length`] si `out` dépasse 255 fois la longueur de
    /// l'empreinte (`out` est alors remis à zéro).
    pub fn expand(&self, info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        let prk = self.key.expose();
        let result = scrubbed(|| match self.algorithm {
            HashAlgorithm::Sha256 => <Hkdf<Sha256> as HkdfFromPrk>::expand(prk, info, out),
            HashAlgorithm::Sha384 => <Hkdf<Sha384> as HkdfFromPrk>::expand(prk, info, out),
        });
        if result.is_err() {
            zeroize::Zeroize::zeroize(out);
        }
        result
    }

    /// HKDF-Expand de `len` octets, rendus en [`SecretBytes`].
    ///
    /// # Errors
    /// Comme [`Prk::expand`].
    pub fn expand_to_secret(&self, info: &[&[u8]], len: usize) -> Result<SecretBytes, CryptoError> {
        let mut out = SecretBytes::new(alloc::vec![0u8; len]);
        self.expand(info, out.expose_mut())?;
        Ok(out)
    }

    /// HMAC sous cette clé (le `Finished` de TLS 1.3 : clé de fin dérivée
    /// puis HMAC de la transcription).
    #[must_use]
    pub fn hmac(&self, parts: &[&[u8]]) -> MacTag {
        HmacKey {
            algorithm: self.algorithm,
            key: SecretBytes::copy_of(self.key.expose()),
        }
        .sign(parts)
    }
}

impl fmt::Debug for Prk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Prk({:?}, …)", self.algorithm)
    }
}

/// Expansion par `hkdf` depuis une clé pseudo-aléatoire connue.
trait HkdfFromPrk {
    fn expand(prk: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError>;
}

impl HkdfFromPrk for Hkdf<Sha256> {
    fn expand(prk: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        Self::from_prk(prk)
            .map_err(|_| CryptoError::Length)?
            .expand_multi_info(info, out)
            .map_err(|_| CryptoError::Length)
    }
}

impl HkdfFromPrk for Hkdf<Sha384> {
    fn expand(prk: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        Self::from_prk(prk)
            .map_err(|_| CryptoError::Length)?
            .expand_multi_info(info, out)
            .map_err(|_| CryptoError::Length)
    }
}

/// HKDF complète (extraction puis expansion) de longueur quelconque, sans
/// refus d'IKM vide, pour rejouer les vecteurs publics seulement (RFC 5869,
/// Wycheproof) ; construction de test seulement.
#[cfg(test)]
pub(crate) fn hkdf_for_vectors(
    algorithm: HashAlgorithm,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    Prk::extract_raw(algorithm, salt, ikm).expand(&[info], out)
}
