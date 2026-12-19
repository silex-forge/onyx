//! Primitives de TLS 1.3 (RFC 8446), fonctionnalité `tls` : ce qu'une pile
//! TLS (`rustls` par `onyx-rustls`, ou une pile écrite pour Silex) appelle,
//! et rien de plus. Le protocole n'est pas ici.
//!
//! - [`kx`] : X25519 (RFC 7748), clé éphémère consommée par l'accord, secret
//!   partagé nul refusé ;
//! - [`record`] : protection des enregistrements, ChaCha20-Poly1305 (RFC
//!   8439), AES-128-GCM et AES-256-GCM, **nonce dérivé du numéro
//!   d'enregistrement** (RFC 8446, § 5.3), jamais tiré au hasard ni choisi ;
//! - [`hash`] : SHA-256 et SHA-384 (empreinte de la transcription), HMAC et
//!   HKDF (RFC 5869) sur les deux ;
//! - [`verify`] : vérification des signatures des certificats et de
//!   `CertificateVerify` : ECDSA P-256 et P-384, Ed25519 strict, RSA PKCS#1
//!   v1.5 et RSA-PSS, **vérification seulement**, clés RSA de 2 048 à
//!   8 192 bits.
//!
//! Crates : `curve25519-dalek` (X25519), `chacha20poly1305`, `aes-gcm`
//! (`aes` « fixslice » ou instructions AES, `ghash`/`polyval` à
//! multiplication à temps constant), `sha2`, `hmac`, `hkdf`, `p256`,
//! `p384`, `ecdsa`, `ed25519-dalek`, `rsa`. Tout ce qui touche une clé
//! secrète tourne dans le cadre que `scrubbed` réécrit ensuite ; la
//! vérification d'une signature ne porte que des données publiques.

pub mod hash;
pub mod kx;
pub mod record;
pub mod verify;
