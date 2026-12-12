//! Argon2id v0x13 (RFC 9106), par `argon2` — **jamais audité** (écart
//! assumé, audit exigé avant toute 1.0).
//!
//! - **Mémoire de travail effacée** (relecture I-1) : Onyx alloue lui-même
//!   les blocs d'Argon2id et les remet à zéro avant de les rendre, par
//!   `zeroize` ; `argon2` 0.6.0 rendait sa mémoire telle quelle, et le
//!   dernier bloc suffit à recalculer la clé (RFC 9106, §3.3).
//! - **Paramètres bornés par construction** (relectures I-5 et N-4) : il
//!   n'existe qu'un type de paramètres, [`KdfParams`], et qu'une façon de le
//!   construire, [`KdfParams::new`], qui refuse tout ce qui dépasse 256 Mio,
//!   4 passes ou 4 voies. Un en-tête ne peut être authentifié qu'après
//!   Argon2id : ses paramètres, hostiles ou non, passent par ce même
//!   constructeur, et [`argon2id`] ne peut pas recevoir autre chose.
//! - **Phrase vide refusée** (relecture M-3).

use alloc::vec::Vec;
use argon2::{Algorithm, Argon2, AssociatedData, Block, ParamsBuilder, Version};
use zeroize::Zeroize;

use crate::secret::scrubbed;
use crate::{CryptoError, Key32};

/// Mémoire minimale, en Kio (64 Mio : plancher d’Onyx pour toute dérivation
/// de mot de passe).
pub const M_KIB_MIN: u32 = 65_536;
/// Mémoire maximale, en Kio (256 Mio) : plafond d'Onyx, sans exception. Au
/// plafond des trois paramètres (256 Mio, 4 passes, 4 voies), un essai coûte
/// environ deux secondes sur la machine de mesure (README) : c'est le plus
/// qu'un en-tête hostile puisse faire dépenser par ouverture.
pub const M_KIB_MAX: u32 = 262_144;
/// Passes minimales.
pub const T_MIN: u32 = 3;
/// Passes maximales.
pub const T_MAX: u32 = 4;
/// Voies minimales.
pub const P_MIN: u32 = 1;
/// Voies maximales.
pub const P_MAX: u32 = 4;

/// Paramètres d’Argon2id, **toujours** dans les bornes d’Onyx : les champs
/// sont privés et [`KdfParams::new`] est le seul constructeur. Les mêmes
/// bornes valent pour un choix local et pour des paramètres lus.
///
/// ```compile_fail,E0451
/// let ruineux = onyx_crypto::KdfParams { m_kib: 1_048_576, t: 64, p: 16 };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl KdfParams {
    /// Défaut d'un coffre : 256 Mio, t = 3, p = 4. Pour une connexion, où
    /// l'on vise moins d'une seconde, voir les valeurs proposées dans le
    /// README : elles dépendent de la machine et ne sont pas figées ici.
    pub const DEFAULT: Self = Self {
        m_kib: 262_144,
        t: 3,
        p: 4,
    };

    /// Paramètres vérifiés, qu'ils soient choisis ou lus d'un en-tête non
    /// encore authentifié : refusés avant tout calcul hors des bornes.
    ///
    /// # Errors
    /// [`CryptoError::KdfParams`] hors de `M_KIB_MIN..=M_KIB_MAX`,
    /// `T_MIN..=T_MAX` ou `P_MIN..=P_MAX`.
    pub fn new(m_kib: u32, t: u32, p: u32) -> Result<Self, CryptoError> {
        if m_kib < M_KIB_MIN || t < T_MIN || p < P_MIN {
            return Err(CryptoError::KdfParams);
        }
        if m_kib > M_KIB_MAX || t > T_MAX || p > P_MAX {
            return Err(CryptoError::KdfParams);
        }
        Ok(Self { m_kib, t, p })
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
    let mut key = Key32::zeroed();
    let result = scrubbed(|| {
        run(
            params.m_kib,
            params.t,
            params.p,
            passphrase,
            salt,
            &[],
            &[],
            key.bytes_mut(),
        )
    });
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
