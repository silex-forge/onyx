//! Types secrets (conception D13) : effacés à la libération par `zeroize`,
//! sans `Clone`, sans `Debug` qui montre le contenu ; et nettoyage de la
//! pile après une primitive ([`scrub_stack`]).
//!
//! Les primitives (`hkdf`, `chacha20poly1305`, `argon2`, `ed25519-dalek`)
//! laissent dans leurs cadres de pile morts des copies de secrets (états
//! HMAC, tableaux temporaires, nonce de signature ; ticket
//! RustCrypto/KDFs#215 pour `hkdf`). Chaque opération d'Onyx fait tout ce qui
//! touche un secret par `scrubbed` : le travail tourne dans un cadre à
//! part, le seul `#[inline(never)]` de ce mécanisme, puis [`scrub_stack`]
//! réécrit ce cadre et ceux de tout ce qu'il a appelé. Un seul mécanisme,
//! donc une seule chose à prouver : le retrait de cet `#[inline(never)]` fait
//! échouer la mesure en profil optimisé (jusqu'à 0.11.0, chaque module
//! portait le sien, et le retrait de trois d'entre eux ne se voyait pas,
//! relecture 2). Les secrets de taille fixe vivent sur le tas dès leur
//! création : un déplacement ne copie qu'un pointeur. Ce qui est mesuré, et
//! ce qui ne l'est pas : conception, §5.5.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use zeroize::Zeroize;

#[cfg(feature = "random")]
use crate::{CryptoError, EntropySource, Generator};

/// Clé de 32 octets, **rangée sur le tas dès sa création** : déplacer une
/// `Key32` ne copie qu'un pointeur, jamais la clé (relecture M-5), et ses
/// octets sont effacés à la libération. Ni `Clone` ni `Copy` :
///
/// ```compile_fail,E0599
/// let k = onyx_crypto::Key32::from_bytes([0; 32]);
/// let copie = k.clone();
/// ```
pub struct Key32(Box<[u8; 32]>);

impl Key32 {
    /// Clé de ces octets. Le tableau passé par valeur est une copie qui
    /// appartient à l'appelant : à lui de l'effacer s'il le garde, et de
    /// savoir que ses propres déplacements de tableaux laissent des copies.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Box::new(bytes))
    }

    /// Clé nulle, sur le tas, que l'on remplit ensuite en place.
    #[cfg(any(
        feature = "kdf",
        feature = "legacy",
        feature = "password",
        feature = "random",
        feature = "tls"
    ))]
    pub(crate) fn zeroed() -> Self {
        Self(Box::new([0; 32]))
    }

    /// Clé tirée de `rng`, écrite directement sur le tas.
    ///
    /// # Errors
    /// [`CryptoError::Random`] si la source d'entropie refuse ou échoue aux
    /// contrôles de santé ([`Generator::fill`]).
    #[cfg(feature = "random")]
    pub fn random<S: EntropySource>(rng: &mut Generator<S>) -> Result<Self, CryptoError> {
        let mut key = Self::zeroed();
        rng.fill(key.0.as_mut_slice())?;
        Ok(key)
    }

    /// Octets de la clé.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// Zone modifiable, pour qu'une dérivation écrive directement dans la
    /// clé (aucune copie intermédiaire).
    #[cfg(any(
        feature = "kdf",
        feature = "legacy",
        feature = "password",
        feature = "tls"
    ))]
    pub(crate) fn bytes_mut(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }
}

impl Drop for Key32 {
    fn drop(&mut self) {
        let bytes: &mut [u8; 32] = &mut self.0;
        bytes.zeroize();
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key32(…)")
    }
}

/// Clé de 16 octets (AES-128), rangée sur le tas dès sa création et effacée
/// à la libération, comme [`Key32`]. Ni `Clone` ni `Copy` :
///
/// ```compile_fail,E0599
/// let k = onyx_crypto::Key16::from_bytes([0; 16]);
/// let copie = k.clone();
/// ```
pub struct Key16(Box<[u8; 16]>);

impl Key16 {
    /// Clé de ces octets (même remarque que [`Key32::from_bytes`] sur la
    /// copie que garde l'appelant).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Box::new(bytes))
    }

    /// Octets de la clé.
    #[must_use]
    pub fn expose(&self) -> &[u8; 16] {
        &self.0
    }
}

impl Drop for Key16 {
    fn drop(&mut self) {
        let bytes: &mut [u8; 16] = &mut self.0;
        bytes.zeroize();
    }
}

impl fmt::Debug for Key16 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key16(…)")
    }
}

/// Octets secrets de longueur quelconque.
#[derive(Default)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Prend possession de `bytes` (qui sera effacé à la libération).
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Copie de `bytes`.
    #[must_use]
    pub fn copy_of(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// Contenu.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Contenu modifiable (longueur fixe).
    pub fn expose_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Longueur en octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Vrai si vide.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        // Efface toute la capacité, pas seulement la longueur.
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes({} octets)", self.0.len())
    }
}

/// Taille de la zone de pile réécrite par [`scrub_stack`] : au moins le
/// double de la plus grande profondeur de pile qu'une primitive écrit,
/// mesurée dans les deux profils par le test
/// `scrub_zone_is_twice_the_deepest_bare_crate` (20 160 octets pour
/// `chacha20poly1305` en profil de test, 11 864 pour `argon2` en profil
/// optimisé, rustc 1.96.0, x86_64). Jusqu'à 0.11.0 la zone faisait 16 Kio,
/// moins que ce que `chacha20poly1305` écrit en profil de test : aucun
/// secret n'y avait été trouvé plus bas, mais rien ne le garantissait
/// (soupçon de la relecture 2). **Une opération d'Onyx demande donc cette
/// taille de pile en plus de celle de sa primitive.**
#[cfg(not(miri))]
pub const SCRUB_BYTES: usize = 48 * 1024;
/// Sous Miri, la pile n'a pas de cadres morts à relire (Miri ne
/// l'interprète pas comme la machine) : la zone est réduite pour que
/// l'interprétation reste praticable, le code exercé étant le même.
#[cfg(miri)]
pub const SCRUB_BYTES: usize = 256;

/// Réécrit de zéros `SCRUB_BYTES` octets de pile sous le cadre appelant :
/// les cadres morts des primitives appelées juste avant y étaient.
/// L'écriture passe par `zeroize` (volatile) : le compilateur ne peut pas
/// la retirer.
///
/// La zone est faite de mots de 64 bits : `zeroize` écrit un mot volatil à
/// la fois, huit fois moins d'écritures qu'octet par octet pour la même
/// étendue de pile (0.17.0 : le balayage pesait plus que le chiffrement
/// d'une étendue de 4 Kio, mesuré par l'exemple `banc`).
#[inline(never)]
pub fn scrub_stack() {
    let mut zone = [0xa5a5_a5a5_a5a5_a5a5_u64; SCRUB_BYTES / 8];
    zone.zeroize();
    core::hint::black_box(&zone);
}

/// Lance `work` dans un cadre à part, puis réécrit la pile que ce cadre et
/// tout ce qu'il a appelé occupaient ([`scrub_stack`]). `work` ne rend que
/// ce qui peut traverser la pile : un résultat, une valeur publique, ou un
/// secret déjà sur le tas.
#[cfg_attr(
    not(any(
        feature = "kdf",
        feature = "legacy",
        feature = "password",
        feature = "random",
        feature = "sign",
        feature = "tls"
    )),
    allow(dead_code)
)]
pub(crate) fn scrubbed<T>(work: impl FnOnce() -> T) -> T {
    let out = isolated(work);
    scrub_stack();
    out
}

/// Le cadre à part de [`scrubbed`] : jamais fondu dans celui de l'appelant,
/// que [`scrub_stack`] ne réécrit pas.
#[inline(never)]
#[cfg_attr(
    not(any(
        feature = "kdf",
        feature = "legacy",
        feature = "password",
        feature = "random",
        feature = "sign",
        feature = "tls"
    )),
    allow(dead_code)
)]
fn isolated<T>(work: impl FnOnce() -> T) -> T {
    work()
}
