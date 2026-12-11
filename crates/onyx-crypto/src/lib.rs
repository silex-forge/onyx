//! Cryptographie d'Obsidienne : enveloppes fines des primitives (aucune
//! n'est écrite ici), types secrets effacés à la libération, hiérarchie de
//! clés du coffre (conception D9 à D13, format §3 et §4).
//!
//! Chaque crate tierce n'est appelée que depuis un module : `aead`
//! (`chacha20poly1305`), `kdf` (`hkdf`, `sha2`), `argon` (`argon2`),
//! `digest` (`sha2`, `subtle`), `secret` (`zeroize`).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod aead;
pub mod argon;
pub mod digest;
mod error;
pub mod kdf;
pub mod keys;
pub mod rng;
pub mod secret;

pub use argon::KdfParams;
pub use error::CryptoError;
pub use kdf::{hkdf_sha256_for_vectors, hkdf_sha512, scrub_stack};
pub use rng::{RandomError, RandomSource};
pub use secret::{Key32, SecretBytes};
