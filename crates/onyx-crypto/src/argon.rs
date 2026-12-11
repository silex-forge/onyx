//! Argon2id v0x13 (RFC 9106), par `argon2` — **jamais audité** (écart
//! assumé, audit exigé avant toute 1.0).
//!
//! - **Mémoire de travail effacée** (relecture I-1) : Onyx alloue lui-même
//!   les blocs d'Argon2id et les remet à zéro avant de les rendre, par
//!   `zeroize` ; `argon2` 0.6.0 rendait sa mémoire telle quelle, et le
//!   dernier bloc suffit à recalculer la clé (RFC 9106, §3.3).
//! - **Paramètres lus d'un fichier** (relecture I-5) : un en-tête ne peut
//!   être authentifié qu'après Argon2id ; ses paramètres passent donc par
//!   [`KdfParams::from_untrusted`] et une [`KdfPolicy`] que l'appelant fixe,
//!   refusés **avant** tout calcul s'ils dépassent ses plafonds.
//! - **Phrase vide refusée** (relecture M-3).

use alloc::vec::Vec;
use argon2::{Algorithm, Argon2, AssociatedData, Block, ParamsBuilder, Version};
use zeroize::Zeroize;

use crate::{CryptoError, Key32, scrub_stack};

/// Mémoire minimale, en Kio (64 Mio : plancher d’Onyx pour toute dérivation
/// de mot de passe).
pub const M_KIB_MIN: u32 = 65_536;
/// Mémoire maximale, en Kio (1 Gio) : plafond absolu d'un choix local
/// ([`KdfParams::new`]) ; un paramètre lu passe par une [`KdfPolicy`], bien
/// plus basse par défaut.
pub const M_KIB_MAX: u32 = 1_048_576;
/// Passes minimales.
pub const T_MIN: u32 = 3;
/// Passes maximales.
pub const T_MAX: u32 = 64;
/// Voies minimales.
pub const P_MIN: u32 = 1;
/// Voies maximales.
pub const P_MAX: u32 = 16;

/// Paramètres d’Argon2id, toujours dans les bornes d’Onyx.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl KdfParams {
    /// Défaut recommandé : 256 Mio, t = 3, p = 4.
    pub const DEFAULT: Self = Self {
        m_kib: 262_144,
        t: 3,
        p: 4,
    };

    /// Paramètres validés, **choisis localement** (création d'un coffre, d'un
    /// export). Des paramètres lus d'un fichier passent par
    /// [`KdfParams::from_untrusted`].
    ///
    /// # Errors
    /// [`CryptoError::KdfParams`] hors des bornes `M_KIB_*`, `T_*`, `P_*`.
    pub fn new(m_kib: u32, t: u32, p: u32) -> Result<Self, CryptoError> {
        let ok = (M_KIB_MIN..=M_KIB_MAX).contains(&m_kib)
            && (T_MIN..=T_MAX).contains(&t)
            && (P_MIN..=P_MAX).contains(&p);
        if ok {
            Ok(Self { m_kib, t, p })
        } else {
            Err(CryptoError::KdfParams)
        }
    }

    /// Paramètres **lus** (en-tête non encore authentifié, export reçu) :
    /// refusés avant tout calcul s'ils sortent des bornes d'Onyx ou
    /// dépassent les plafonds de `policy`.
    ///
    /// # Errors
    /// [`CryptoError::KdfParams`] hors des bornes, [`CryptoError::KdfPolicy`]
    /// au-delà de la politique.
    pub fn from_untrusted(
        m_kib: u32,
        t: u32,
        p: u32,
        policy: &KdfPolicy,
    ) -> Result<Self, CryptoError> {
        let params = Self::new(m_kib, t, p)?;
        if m_kib > policy.max_m_kib || t > policy.max_t || p > policy.max_p {
            return Err(CryptoError::KdfPolicy);
        }
        Ok(params)
    }

    /// Mémoire, en Kio.
    #[must_use]
    pub fn m_kib(&self) -> u32 {
        self.m_kib
    }

    /// Passes.
    #[must_use]
    pub fn t(&self) -> u32 {
        self.t
    }

    /// Voies.
    #[must_use]
    pub fn p(&self) -> u32 {
        self.p
    }
}

/// Plafonds acceptés pour des paramètres d'Argon2id **lus** : ce qu'une
/// ouverture peut coûter au plus, en mémoire et en temps, avant que l'on
/// sache si l'en-tête est authentique.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfPolicy {
    max_m_kib: u32,
    max_t: u32,
    max_p: u32,
}

impl KdfPolicy {
    /// Politique par défaut : les paramètres par défaut d'Onyx et pas
    /// au-delà (256 Mio, 4 passes, 4 voies), soit quelques secondes au plus
    /// par essai sur la machine de mesure.
    pub const DEFAULT: Self = Self {
        max_m_kib: 262_144,
        max_t: 4,
        max_p: 4,
    };

    /// Politique de l'appelant ; ses plafonds ne dépassent pas les bornes
    /// absolues d'Onyx et ne descendent pas sous ses planchers.
    ///
    /// # Errors
    /// [`CryptoError::KdfParams`] si un plafond sort des bornes.
    pub fn new(max_m_kib: u32, max_t: u32, max_p: u32) -> Result<Self, CryptoError> {
        KdfParams::new(max_m_kib, max_t, max_p)?;
        Ok(Self {
            max_m_kib,
            max_t,
            max_p,
        })
    }

    /// Mémoire maximale acceptée, en Kio.
    #[must_use]
    pub fn max_m_kib(&self) -> u32 {
        self.max_m_kib
    }

    /// Passes maximales acceptées.
    #[must_use]
    pub fn max_t(&self) -> u32 {
        self.max_t
    }

    /// Voies maximales acceptées.
    #[must_use]
    pub fn max_p(&self) -> u32 {
        self.max_p
    }
}

/// Mémoire de travail d'Argon2id, allouée par Onyx et remise à zéro avant
/// d'être rendue, même si le calcul échoue ou panique (`Drop`).
struct Memory(Vec<Block>);

impl Memory {
    fn new(blocks: usize) -> Result<Self, CryptoError> {
        let mut v = Vec::new();
        v.try_reserve_exact(blocks)
            .map_err(|_| CryptoError::Argon2)?;
        v.resize(blocks, Block::new());
        Ok(Self(v))
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run(
    m_kib: u32,
    t: u32,
    p: u32,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    data: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let mut builder = ParamsBuilder::new();
    builder
        .m_cost(m_kib)
        .t_cost(t)
        .p_cost(p)
        .output_len(out.len());
    if !data.is_empty() {
        builder.data(AssociatedData::new(data).map_err(|_| CryptoError::Argon2)?);
    }
    let params = builder.build().map_err(|_| CryptoError::Argon2)?;
    let blocks = params.block_count();
    let argon = if secret.is_empty() {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
    } else {
        Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
            .map_err(|_| CryptoError::Argon2)?
    };
    let mut memory = Memory::new(blocks)?;
    argon
        .hash_password_into_with_memory(password, salt, out, memory.0.as_mut_slice())
        .map_err(|_| CryptoError::Argon2)
}

/// Argon2id de `passphrase` sous `salt`, sortie de 32 octets. La mémoire
/// de travail est effacée avant d'être rendue.
///
/// # Errors
/// [`CryptoError::EmptyPassphrase`] si `passphrase` est vide ;
/// [`CryptoError::Argon2`] si la mémoire est refusée ou la phrase trop
/// longue.
pub fn argon2id(
    params: &KdfParams,
    passphrase: &[u8],
    salt: &[u8; 16],
) -> Result<Key32, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::EmptyPassphrase);
    }
    let mut key = Key32::from_bytes([0; 32]);
    let result = run(
        params.m_kib,
        params.t,
        params.p,
        passphrase,
        salt,
        &[],
        &[],
        key.bytes_mut(),
    );
    scrub_stack();
    result.map(|()| key)
}

/// Argon2id complet (secret et données associées, paramètres libres), pour
/// rejouer les vecteurs de la RFC 9106 seulement.
///
/// # Errors
/// [`CryptoError::Argon2`] si la crate refuse les paramètres.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn argon2id_for_vectors(
    m_kib: u32,
    t: u32,
    p: u32,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    data: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    run(m_kib, t, p, password, salt, secret, data, out)
}
