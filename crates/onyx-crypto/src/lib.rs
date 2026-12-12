//! Onyx : la couche cryptographique commune de Silex.
//!
//! Des enveloppes sûres autour de primitives éprouvées (aucune n'est écrite
//! ici, et aucune n'a d'audit publié à sa version employée : voir le
//! README) : Argon2id à paramètres validés, XChaCha20-Poly1305 à nonce à
//! usage unique par construction, HKDF-SHA-512 à séparation de domaine
//! obligatoire, SHA-256 d'un tenant ou en flux, Ed25519 en vérification
//! stricte sous domaine et de forme hybride, comparaison à temps constant,
//! clés qui s'effacent et ne se copient ni ne s'impriment, générateur
//! déterministe (ChaCha20) réensemencé à chaque tirage depuis une source
//! d'entropie fournie par l'appelant, qui en répond et peut refuser. Rien ici ne connaît un client
//! particulier.
//!
//! Chaque famille est une fonctionnalité Cargo, aucune n'est active par
//! défaut : `hash` (module `digest`), `kdf` (`kdf`), `password` (`argon`),
//! `random` (`rng`), `aead` (`aead`, qui active `random`) et `sign`
//! (`sign`). Le socle (types secrets, [`Domain`], [`scrub_stack`],
//! [`CryptoError`]) est toujours compilé et ne tire que `zeroize`.
//!
//! Chaque crate tierce n'est appelée que depuis un module : `aead`
//! (`chacha20poly1305`), `rng` (`chacha20`), `kdf` (`hkdf`, `sha2`), `argon` (`argon2`),
//! `digest` (`sha2`, `subtle`), `secret` (`zeroize`), `sign`
//! (`ed25519-dalek`, `curve25519-dalek`).
//!
//! Les primitives nues qui rejouent les vecteurs publics (nonce choisi,
//! signature sans domaine, Argon2id sous les planchers) n'existent que dans
//! la construction de test de la crate : un client ne peut pas les nommer.
//!
//! ```compile_fail
//! let _ = onyx_crypto::aead::chacha20poly1305_for_vectors;
//! ```
//! ```compile_fail
//! let _ = onyx_crypto::aead::seal_for_vectors;
//! ```
//! ```compile_fail
//! let _ = onyx_crypto::rng::Generator::<&mut dyn onyx_crypto::EntropySource>::numbered_for_vectors;
//! ```
//! ```compile_fail
//! let _ = onyx_crypto::sign::ed25519_sign_for_vectors;
//! ```
//! ```compile_fail
//! let _ = onyx_crypto::sign::ed25519_verify_for_vectors;
//! ```
//! ```compile_fail
//! let _ = onyx_crypto::argon::argon2id_for_vectors;
//! ```
//! ```compile_fail
//! let _ = onyx_crypto::kdf::hkdf_sha256_for_vectors;
//! ```
//! ```compile_fail
//! let _ = onyx_crypto::kdf::hkdf_sha512_for_vectors;
//! ```
#![no_std]
#![forbid(unsafe_code)]

// Sur une cible x86_64 sans SSE2 (sans virgule flottante matérielle :
// `x86_64-unknown-none`, et aussi `x86_64-unknown-uefi`, vérifié en 0.7.1,
// relecture S-3), rustc 1.96.0 plante (SIGILL dans LLVM) en compilant le
// moteur AVX2 de `poly1305`, et de même sur le dorsal vectoriel de
// `curve25519-dalek` ; et un moteur vectoriel de `chacha20`, choisi à
// l'exécution, n'a rien à faire sur une cible qui ne sauve pas ces
// registres. Le contournement, des moteurs portables, se choisit par des
// options de compilation que Cargo ne transmet pas d'un dépôt à ses
// clients : chaque client doit poser lui-même celles des familles qu'il
// active (`random` : `chacha20` ; `aead` : `poly1305` et `chacha20` ;
// `sign` : `curve25519-dalek` ; les autres familles n'en demandent aucune).
// Sans elles, la construction s'arrête ici avec la marche à suivre, au lieu
// de planter.
#[cfg(all(
    target_arch = "x86_64",
    not(target_feature = "sse2"),
    feature = "random",
    not(feature = "aead"),
    not(chacha20_backend = "soft")
))]
compile_error!(
    "onyx-crypto (random) sur x86_64 sans SSE2 : moteurs portables exigés (générateur \
     ChaCha20). Ajouter à .cargo/config.toml, pour x86_64-unknown-none comme pour \
     x86_64-unknown-uefi : [target.<cible>] rustflags = \
     [\"--cfg\", 'chacha20_backend=\"soft\"']"
);
#[cfg(all(
    target_arch = "x86_64",
    not(target_feature = "sse2"),
    feature = "aead",
    not(all(poly1305_backend = "soft", chacha20_backend = "soft"))
))]
compile_error!(
    "onyx-crypto (aead) sur x86_64 sans SSE2 : moteurs portables exigés (rustc 1.96.0 plante \
     sur poly1305 AVX2). Ajouter à .cargo/config.toml, pour x86_64-unknown-none comme pour \
     x86_64-unknown-uefi : [target.<cible>] rustflags = \
     [\"--cfg\", 'poly1305_backend=\"soft\"', \"--cfg\", 'chacha20_backend=\"soft\"']"
);
#[cfg(all(
    target_arch = "x86_64",
    not(target_feature = "sse2"),
    feature = "sign",
    not(curve25519_dalek_backend = "serial")
))]
compile_error!(
    "onyx-crypto (sign) sur x86_64 sans SSE2 : moteurs portables exigés (rustc 1.96.0 plante \
     sur le dorsal vectoriel de curve25519-dalek). Ajouter à .cargo/config.toml, pour \
     x86_64-unknown-none comme pour x86_64-unknown-uefi : \
     [target.<cible>] rustflags = [\"--cfg\", 'curve25519_dalek_backend=\"serial\"']"
);

extern crate alloc;
#[cfg(test)]
extern crate std;

#[cfg(all(
    test,
    any(
        feature = "aead",
        feature = "kdf",
        feature = "password",
        feature = "sign"
    )
))]
mod vecteurs;

#[cfg(feature = "aead")]
pub mod aead;
#[cfg(feature = "password")]
pub mod argon;
#[cfg(feature = "hash")]
pub mod digest;
mod domain;
mod error;
#[cfg(feature = "kdf")]
pub mod kdf;
#[cfg(feature = "random")]
pub mod rng;
pub mod secret;
#[cfg(feature = "sign")]
pub mod sign;

#[cfg(feature = "password")]
pub use argon::{KdfParams, KdfPolicy};
pub use domain::Domain;
pub use error::CryptoError;
#[cfg(feature = "kdf")]
pub use kdf::hkdf_sha512;
#[cfg(feature = "random")]
pub use rng::{EntropySource, Generator, RandomError};
pub use secret::{Key32, SecretBytes, scrub_stack};
