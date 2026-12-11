//! Onyx : la couche cryptographique commune de Silex, ici dans le dépôt
//! d'Obsidienne, son premier client, avant d'être extraite telle quelle.
//!
//! Des enveloppes sûres autour de primitives auditées ou éprouvées (aucune
//! n'est écrite ici) : Argon2id à paramètres validés, XChaCha20-Poly1305 à
//! nonce à usage unique par construction, HKDF-SHA-512 à séparation de
//! domaine obligatoire, SHA-256, comparaison à temps constant, clés qui
//! s'effacent et ne se copient ni ne s'impriment, source d'aléa fournie par
//! l'appelant et qui peut refuser. Rien ici ne connaît le coffre.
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
pub mod rng;
pub mod secret;

pub use argon::KdfParams;
pub use error::CryptoError;
pub use kdf::{Domain, hkdf_sha256_for_vectors, hkdf_sha512, scrub_stack};
pub use rng::{RandomError, RandomSource};
pub use secret::{Key32, SecretBytes};
