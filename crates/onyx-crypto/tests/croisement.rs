//! Vérification croisée par vecteurs (conception D28) : `tests/vecteurs/`
//! a été engendré une fois, hors du dépôt, par des implémentations
//! indépendantes (OpenSSL par `cryptography`, référence C d'Argon2 ; outils
//! et versions en tête de chaque fichier et dans la conception, §8) ; ici,
//! Onyx doit retrouver les mêmes octets. Vecteurs de test seulement.
//!
//! Les fichiers sont inclus à la compilation : le test tourne aussi sous
//! Miri, qui isole le système de fichiers.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![cfg(any(feature = "kdf", feature = "password"))]

use std::collections::HashMap;
#[cfg(feature = "kdf")]
use std::sync::OnceLock;

#[cfg(feature = "kdf")]
use onyx_crypto::{Domain, hkdf_sha512};
#[cfg(feature = "password")]
use onyx_crypto::{KdfParams, argon};

const HKDF: &str = include_str!("../../../tests/vecteurs/hkdf.txt");
const ARGON2ID: &str = include_str!("../../../tests/vecteurs/argon2id.txt");

fn blocks(text: &str) -> Vec<HashMap<String, String>> {
    text.split("\n\n")
        .map(|block| {
            block
                .lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split_once(" = "))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect::<HashMap<_, _>>()
        })
        .filter(|b| !b.is_empty())
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn provenance_written_in_each_file() {
    for text in [HKDF, ARGON2ID] {
        let head: String = text.lines().take_while(|l| l.starts_with('#')).collect();
        assert!(head.contains("VECTEURS DE TEST"));
        assert!(head.contains("cryptography 50.0.2"));
        assert!(head.contains("OpenSSL 4.1.0"));
        assert!(head.contains("argon2 20190702-7"));
    }
}

#[test]
#[cfg(feature = "kdf")]
fn hkdf_like_openssl() {
    // Le domaine d'Onyx est l'`info` entière du vecteur ; `Domain` veut une
    // étiquette statique : les `info` décodées vivent dans un statique (et
    // non dans une fuite, que Miri refuserait).
    static INFOS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    let cases = blocks(HKDF);
    assert_eq!(cases.len(), 8);
    let infos = INFOS.get_or_init(|| cases.iter().map(|b| hex(&b["info"])).collect());
    for (b, info) in cases.iter().zip(infos) {
        let okm =
            hkdf_sha512(&Domain::new(info), &hex(&b["sel"]), &[&hex(&b["ikm"])], &[]).unwrap();
        assert_eq!(
            okm.expose().as_slice(),
            hex(&b["okm"]).as_slice(),
            "{}",
            b["nom"]
        );
    }
}

/// Argon2id à 64 et 256 Mio : des heures sous Miri, dont l'interprétation
/// n'apporterait rien de plus que le vecteur de la RFC 9106.
#[test]
#[cfg(feature = "password")]
#[cfg_attr(miri, ignore)]
fn argon2id_like_the_c_reference() {
    let cases = blocks(ARGON2ID);
    assert_eq!(cases.len(), 4);
    for b in cases {
        let params = KdfParams::new(
            b["m"].parse().unwrap(),
            b["t"].parse().unwrap(),
            b["p"].parse().unwrap(),
        )
        .unwrap();
        let salt: [u8; 16] = hex(&b["sel"]).try_into().unwrap();
        let out = argon::argon2id(&params, &hex(&b["phrase"]), &salt).unwrap();
        assert_eq!(
            out.expose().as_slice(),
            hex(&b["sortie"]).as_slice(),
            "{}",
            b["nom"]
        );
    }
}
