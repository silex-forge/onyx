//! Onyx : la couche cryptographique commune de Silex.
//!
//! Des enveloppes sûres autour de primitives éprouvées (aucune n'est écrite
//! ici, et aucune n'a d'audit publié à sa version employée : voir le
//! README) : Argon2id à paramètres validés, XChaCha20-Poly1305 à nonce à
//! usage unique par construction, HKDF-SHA-512 à séparation de domaine
//! obligatoire, SHA-256 d'un tenant ou en flux, Ed25519 en vérification
//! stricte sous domaine et de forme hybride, comparaison à temps constant,
//! clés qui s'effacent et ne se copient ni ne s'impriment, source d'aléa
//! fournie par l'appelant et qui peut refuser. Rien ici ne connaît un client
//! particulier.
//!
//! Chaque crate tierce n'est appelée que depuis un module : `aead`
//! (`chacha20poly1305`), `kdf` (`hkdf`, `sha2`), `argon` (`argon2`),
//! `digest` (`sha2`, `subtle`), `secret` (`zeroize`), `sign`
//! (`ed25519-dalek`, `curve25519-dalek`).
#![no_std]
#![forbid(unsafe_code)]

// Sur `x86_64-unknown-none` (sans virgule flottante matérielle), rustc
// 1.96.0 plante (SIGILL dans LLVM) en compilant le moteur AVX2 de
// `poly1305`, et de même sur le dorsal vectoriel de `curve25519-dalek`. Le
// contournement, des moteurs portables, se choisit par des
// options de compilation que Cargo ne transmet pas d'un dépôt à ses
// clients : chaque client doit les poser lui-même. Sans elles, la
// construction s'arrête ici avec la marche à suivre, au lieu de planter.
#[cfg(all(
    target_arch = "x86_64",
    target_os = "none",
    not(all(
        poly1305_backend = "soft",
        chacha20_backend = "soft",
        curve25519_dalek_backend = "serial"
    ))
))]
compile_error!(
    "onyx-crypto sur x86_64-unknown-none : moteurs portables exigés (rustc 1.96.0 plante sur \
     poly1305 AVX2 et sur le dorsal vectoriel de curve25519-dalek). Ajouter à \
     .cargo/config.toml : [target.x86_64-unknown-none] rustflags = [\"--cfg\", \
     'poly1305_backend=\"soft\"', \"--cfg\", 'chacha20_backend=\"soft\"', \"--cfg\", \
     'curve25519_dalek_backend=\"serial\"']"
);

extern crate alloc;

pub mod aead;
pub mod argon;
pub mod digest;
mod error;
pub mod kdf;
pub mod rng;
pub mod secret;
pub mod sign;

pub use argon::KdfParams;
pub use error::CryptoError;
pub use kdf::{Domain, hkdf_sha256_for_vectors, hkdf_sha512, scrub_stack};
pub use rng::{RandomError, RandomSource};
pub use secret::{Key32, SecretBytes};
