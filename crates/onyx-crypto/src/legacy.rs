//! **Primitives anciennes**, seulement pour les protocoles qui les imposent
//! (fonctionnalité `legacy`) : SHA-1 (FIPS 180-4), HMAC-SHA1 (RFC 2104),
//! PBKDF2-HMAC-SHA1 (RFC 8018) et AES key wrap (RFC 3394), par `sha1`,
//! `hmac`, `pbkdf2`, `aes` et `aes-kw`.
//!
//! **SHA-1 n'est plus résistant aux collisions** (SHAttered, 2017). Rien ici
//! ne doit servir à un usage nouveau : HMAC-SHA1 et PBKDF2-HMAC-SHA1 ne
//! reposent pas sur cette propriété, et WPA2 les impose ; l'empreinte nue
//! ne sert qu'aux protocoles qui la nomment. Pour tout le reste : SHA-256
//! (`hash`), HKDF-SHA-512 (`kdf`), Argon2id (`password`).
//!
//! Chaque fonction exige un [`Protocol`] : l'appel dit lui-même pour quel
//! protocole ancien il existe (`legacy::hmac_sha1(Protocol::Wpa2, …)`), et
//! un protocole de plus est une décision écrite d'Onyx (nouvelle variante),
//! pas un choix du client.
//!
//! Temps constant : SHA-1 et HMAC ne branchent pas sur les données ; la
//! vérification d'une étiquette tronquée compare à temps constant
//! (`hmac`) ; AES est la version « fixslice » de `aes`, sans table, ou les
//! instructions AES du processeur sur l'hôte (le moteur logiciel est imposé
//! sur la cible sans `std`). Tout ce qui touche une clé tourne dans le
//! cadre que `scrubbed` réécrit ensuite.
//!
//! ```
//! use onyx_crypto::legacy::{self, Protocol};
//! use onyx_crypto::Key16;
//! // Vecteur de la RFC 3394, § 4.1 (données de test publiques).
//! let kek = Key16::from_bytes(*b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f");
//! let key = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff";
//! let wrapped = legacy::aes128_wrap(Protocol::Wpa2, &kek, key)?;
//! assert_eq!(legacy::aes128_unwrap(Protocol::Wpa2, &kek, &wrapped)?.expose(), key);
//! # Ok::<(), onyx_crypto::CryptoError>(())
//! ```

use aes_kw::{KwAes128, KwAes256};
use alloc::vec;
use alloc::vec::Vec;
use hmac::{Hmac, KeyInit, Mac};
use sha1::{Digest, Sha1};

use crate::secret::scrubbed;
use crate::{CryptoError, Key16, Key32, SecretBytes};

/// Protocole ancien qui impose ces primitives. Une variante de plus est une
/// décision d'Onyx, écrite dans sa conception.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Protocol {
    /// WPA2-Personnel (IEEE 802.11i) : PSK par PBKDF2-HMAC-SHA1, PRF et MIC
    /// des trames EAPOL-Key par HMAC-SHA1, clé de groupe enveloppée par AES
    /// key wrap.
    Wpa2,
}

/// Longueur d'une empreinte SHA-1, et d'une étiquette HMAC-SHA1 entière.
pub const SHA1_LEN: usize = 20;
/// Étiquette tronquée la plus courte acceptée : la moitié de l'empreinte
/// (RFC 2104, § 5).
pub const MIN_TRUNCATED_TAG: usize = 10;
/// Longueur de l'en-tête d'intégrité ajouté par l'AES key wrap.
pub const WRAP_OVERHEAD: usize = 8;
/// Plus petite clé que l'AES key wrap enveloppe (RFC 3394 : n ≥ 2 blocs de
/// 64 bits).
pub const MIN_WRAPPED_KEY: usize = 16;

/// SHA-1 de la concaténation de `parts`. L'empreinte n'est pas secrète.
#[must_use]
pub fn sha1(_protocol: Protocol, parts: &[&[u8]]) -> [u8; SHA1_LEN] {
    let mut hasher = Sha1::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// HMAC-SHA1 sous `key`, prêt à recevoir le message.
fn mac(key: &[u8], parts: &[&[u8]]) -> Hmac<Sha1> {
    // HMAC accepte une clé de toute longueur (RFC 2104 : complétée ou
    // remplacée par son empreinte) : `new_from_slice` ne refuse jamais ici,
    // et le repli n'est pas atteignable (aucune panique).
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| <Hmac<Sha1> as KeyInit>::new(&Default::default()));
    for part in parts {
        mac.update(part);
    }
    mac
}

/// HMAC-SHA1 de la concaténation de `parts` sous `key`. **Si l'étiquette
/// sert de clé** (PRF de WPA2), c'est à l'appelant de l'effacer : elle est
/// rendue dans un tableau, comme une étiquette publique.
#[must_use]
pub fn hmac_sha1(_protocol: Protocol, key: &[u8], parts: &[&[u8]]) -> [u8; SHA1_LEN] {
    scrubbed(|| mac(key, parts).finalize().into_bytes().into())
}

/// Vérifie que `tag` est le début de HMAC-SHA1(`key`, `parts`) (MIC d'une
/// trame EAPOL-Key : 16 octets), à temps constant.
///
/// # Errors
/// [`CryptoError::Authentication`] si l'étiquette est fausse, ou si sa
/// longueur sort de [`MIN_TRUNCATED_TAG`]..=[`SHA1_LEN`] (une étiquette
/// vide ne prouverait rien).
pub fn hmac_sha1_verify(
    _protocol: Protocol,
    key: &[u8],
    parts: &[&[u8]],
    tag: &[u8],
) -> Result<(), CryptoError> {
    if !(MIN_TRUNCATED_TAG..=SHA1_LEN).contains(&tag.len()) {
        return Err(CryptoError::Authentication);
    }
    scrubbed(|| mac(key, parts).verify_truncated_left(tag)).map_err(|_| CryptoError::Authentication)
}

/// PBKDF2-HMAC-SHA1 brute, de longueur quelconque (`out`).
fn pbkdf2_raw(password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) {
    // Même raison que `mac` : la longueur de la clé n'est jamais refusée, et
    // `rounds` est vérifié par l'appelant.
    let _ = pbkdf2::pbkdf2::<Hmac<Sha1>>(password, salt, rounds, out);
}

/// PBKDF2-HMAC-SHA1 de `password` et `salt` en `rounds` tours, 32 octets
/// (la PSK de WPA2 : phrase secrète, SSID, 4 096 tours), écrits directement
/// dans la [`Key32`] rendue.
///
/// # Errors
/// [`CryptoError::EmptyPassphrase`] si `password` est vide ;
/// [`CryptoError::KdfParams`] si `rounds` vaut 0.
pub fn pbkdf2_hmac_sha1(
    _protocol: Protocol,
    password: &[u8],
    salt: &[u8],
    rounds: u32,
) -> Result<Key32, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::EmptyPassphrase);
    }
    if rounds == 0 {
        return Err(CryptoError::KdfParams);
    }
    let mut key = Key32::zeroed();
    scrubbed(|| pbkdf2_raw(password, salt, rounds, key.bytes_mut()));
    Ok(key)
}

/// PBKDF2-HMAC-SHA1 de longueur quelconque, sans les refus de
/// [`pbkdf2_hmac_sha1`], pour rejouer les vecteurs publics seulement (RFC
/// 6070, Wycheproof) ; construction de test seulement.
#[cfg(test)]
pub(crate) fn pbkdf2_hmac_sha1_for_vectors(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    out: &mut [u8],
) {
    scrubbed(|| pbkdf2_raw(password, salt, rounds, out));
}

/// Taille d'une clé à envelopper : multiple de 8 octets, au moins
/// [`MIN_WRAPPED_KEY`].
fn check_plain_len(len: usize) -> Result<(), CryptoError> {
    if len < MIN_WRAPPED_KEY || !len.is_multiple_of(8) {
        Err(CryptoError::Length)
    } else {
        Ok(())
    }
}

/// AES key wrap de `key` sous la clé de chiffrement de clé `kek`.
fn wrap_with(
    wrap: impl FnOnce(&[u8], &mut [u8]) -> Result<(), aes_kw::Error>,
    key: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    check_plain_len(key.len())?;
    let mut out = vec![0u8; key.len().saturating_add(WRAP_OVERHEAD)];
    scrubbed(|| wrap(key, &mut out)).map_err(|_| CryptoError::Length)?;
    Ok(out)
}

/// Désenveloppe `wrapped` ; le contrôle d'intégrité (A6A6A6A6A6A6A6A6, RFC
/// 3394 § 2.2.3) refuse toute modification.
fn unwrap_with(
    unwrap: impl FnOnce(&[u8], &mut [u8]) -> Result<(), aes_kw::Error>,
    wrapped: &[u8],
) -> Result<SecretBytes, CryptoError> {
    let plain_len = wrapped
        .len()
        .checked_sub(WRAP_OVERHEAD)
        .ok_or(CryptoError::Length)?;
    check_plain_len(plain_len)?;
    let mut plain = SecretBytes::new(vec![0u8; plain_len]);
    scrubbed(|| unwrap(wrapped, plain.expose_mut())).map_err(|e| match e {
        aes_kw::Error::IntegrityCheckFailed => CryptoError::Authentication,
        _ => CryptoError::Length,
    })?;
    Ok(plain)
}

/// AES-128 key wrap (RFC 3394) de `key` sous `kek` : rend `key.len() + 8`
/// octets, publics.
///
/// # Errors
/// [`CryptoError::Length`] si `key` n'est pas un multiple de 8 octets d'au
/// moins [`MIN_WRAPPED_KEY`].
pub fn aes128_wrap(_protocol: Protocol, kek: &Key16, key: &[u8]) -> Result<Vec<u8>, CryptoError> {
    wrap_with(
        |k, out| {
            KwAes128::new(kek.expose().into())
                .wrap_key(k, out)
                .map(|_| ())
        },
        key,
    )
}

/// Désenveloppe `wrapped` (RFC 3394, AES-128) sous `kek` ; la clé rendue
/// est secrète.
///
/// # Errors
/// [`CryptoError::Length`] si la taille ne convient pas ;
/// [`CryptoError::Authentication`] si le contrôle d'intégrité échoue (clé
/// fausse ou données modifiées).
pub fn aes128_unwrap(
    _protocol: Protocol,
    kek: &Key16,
    wrapped: &[u8],
) -> Result<SecretBytes, CryptoError> {
    unwrap_with(
        |w, out| {
            KwAes128::new(kek.expose().into())
                .unwrap_key(w, out)
                .map(|_| ())
        },
        wrapped,
    )
}

/// AES-256 key wrap (RFC 3394) de `key` sous `kek`.
///
/// # Errors
/// Comme [`aes128_wrap`].
pub fn aes256_wrap(_protocol: Protocol, kek: &Key32, key: &[u8]) -> Result<Vec<u8>, CryptoError> {
    wrap_with(
        |k, out| {
            KwAes256::new(kek.expose().into())
                .wrap_key(k, out)
                .map(|_| ())
        },
        key,
    )
}

/// Désenveloppe `wrapped` (RFC 3394, AES-256) sous `kek`.
///
/// # Errors
/// Comme [`aes128_unwrap`].
pub fn aes256_unwrap(
    _protocol: Protocol,
    kek: &Key32,
    wrapped: &[u8],
) -> Result<SecretBytes, CryptoError> {
    unwrap_with(
        |w, out| {
            KwAes256::new(kek.expose().into())
                .unwrap_key(w, out)
                .map(|_| ())
        },
        wrapped,
    )
}
