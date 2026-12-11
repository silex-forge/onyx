//! Hiérarchie de clés du coffre (conception D9, format §3).

use crate::{CryptoError, Key32, hkdf_sha512};

/// Étiquette de VWK.
pub const INFO_VWK: &[u8] = b"obsidienne.vwk.v1";
/// Étiquette de RWK (clé de récupération du coffre renforcé, format §5.1.1).
pub const INFO_RECOVERY: &[u8] = b"obsidienne.recovery.v1";
/// Étiquette de la clé du catalogue.
pub const INFO_CATALOGUE: &[u8] = b"obsidienne.catalogue.v1";
/// Étiquette de la clé d'enveloppe des clés d'entrée.
pub const INFO_ENTRY_KEY: &[u8] = b"obsidienne.entry-key.v1";
/// Étiquette de la clé d'export.
pub const INFO_EXPORT: &[u8] = b"obsidienne.export.v1";

/// VWK = HKDF-SHA-512(sel = `vault_uuid`, VSK ‖ R, `INFO_VWK` ‖ LE16(drapeaux)),
/// R étant la sortie d'Argon2id de la phrase (coffre renforcé) ou rien.
///
/// # Errors
/// Celles de [`hkdf_sha512`].
pub fn vwk(
    vsk: &Key32,
    vault_uuid: &[u8; 16],
    flags: u16,
    reinforced: Option<&Key32>,
) -> Result<Key32, CryptoError> {
    let flags = flags.to_le_bytes();
    match reinforced {
        Some(r) => hkdf_sha512(vault_uuid, &[vsk.expose(), r.expose()], &[INFO_VWK, &flags]),
        None => hkdf_sha512(vault_uuid, &[vsk.expose()], &[INFO_VWK, &flags]),
    }
}

/// RWK = HKDF-SHA-512(sel = `vault_uuid`, VSK ‖ RK, `INFO_RECOVERY`).
///
/// # Errors
/// Celles de [`hkdf_sha512`].
pub fn rwk(vsk: &Key32, vault_uuid: &[u8; 16], rk: &Key32) -> Result<Key32, CryptoError> {
    hkdf_sha512(vault_uuid, &[vsk.expose(), rk.expose()], &[INFO_RECOVERY])
}

/// Clé d'export : HKDF-SHA-512(sel = `export_uuid`, sortie d'Argon2id,
/// `INFO_EXPORT`).
///
/// # Errors
/// Celles de [`hkdf_sha512`].
pub fn export_key(argon_out: &Key32, export_uuid: &[u8; 16]) -> Result<Key32, CryptoError> {
    hkdf_sha512(export_uuid, &[argon_out.expose()], &[INFO_EXPORT])
}

/// Clés tirées de VK.
#[derive(Debug)]
pub struct VaultKeys {
    /// K_cat : chiffre le catalogue.
    pub catalogue: Key32,
    /// K_wrap : enveloppe les clés d'entrée.
    pub wrap: Key32,
}

/// K_cat et K_wrap (format §3.3). Deux extractions identiques valent une
/// extraction suivie de deux expansions : HKDF-Expand ne dépend que de PRK.
///
/// # Errors
/// Celles de [`hkdf_sha512`].
pub fn derive(vk: &Key32, vault_uuid: &[u8; 16]) -> Result<VaultKeys, CryptoError> {
    Ok(VaultKeys {
        catalogue: hkdf_sha512(vault_uuid, &[vk.expose()], &[INFO_CATALOGUE])?,
        wrap: hkdf_sha512(vault_uuid, &[vk.expose()], &[INFO_ENTRY_KEY])?,
    })
}
