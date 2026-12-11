//! Argon2id v0x13 (RFC 9106), par `argon2` — **jamais audité** (écart
//! assumé, audit exigé avant toute 1.0).

use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};

use crate::{CryptoError, Key32, kdf::scrub_stack};

/// Mémoire minimale, en Kio (64 Mio : plancher d’Onyx pour toute dérivation
/// de mot de passe).
pub const M_KIB_MIN: u32 = 65_536;
/// Mémoire maximale, en Kio (1 Gio).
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

    /// Paramètres validés.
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
    let argon = if secret.is_empty() {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
    } else {
        Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
            .map_err(|_| CryptoError::Argon2)?
    };
    argon
        .hash_password_into(password, salt, out)
        .map_err(|_| CryptoError::Argon2)
}

/// Argon2id de `passphrase` sous `salt`, sortie de 32 octets.
///
/// # Errors
/// [`CryptoError::Argon2`] si la mémoire est refusée ou la phrase trop
/// longue.
pub fn argon2id(
    params: &KdfParams,
    passphrase: &[u8],
    salt: &[u8; 16],
) -> Result<Key32, CryptoError> {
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
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn argon2id_for_vectors(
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
