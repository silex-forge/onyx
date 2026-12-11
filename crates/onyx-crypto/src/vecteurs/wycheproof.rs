//! Vecteurs de Wycheproof (C2SP/wycheproof, Apache-2.0 ; révision et
//! provenance dans NOTICE), lus depuis les fichiers JSON copiés tels quels
//! dans tests/vecteurs/wycheproof/ : aucun téléchargement à l'exécution.
//!
//! Chaque vecteur est jugé, aucun n'est sauté en silence : un vecteur que
//! l'interface d'Onyx ne peut pas exprimer (nonce ou signature de mauvaise
//! longueur) doit être marqué invalide par Wycheproof, et il est compté.
//! Les écarts avec Wycheproof sont listés et justifiés là où ils sont
//! vérifiés (Ed25519 : clés de petit ordre ou à torsion), et dans
//! docs/design/conception.md, §6.
//!
//! Sous Miri, un vecteur sur `STRIDE` seulement : l'interprète est des
//! milliers de fois plus lent, et le chemin exercé est le même.

// Tests : les paniques sont les échecs, l'arithmétique et l'indexation
// portent sur des données construites ici.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
#![cfg(any(feature = "aead", feature = "kdf", feature = "sign"))]

#[allow(dead_code)]
mod commun;
#[allow(dead_code)]
#[path = "commun/json.rs"]
mod json;

use commun::hex;
use json::Value;

/// Un vecteur sur `STRIDE` sous Miri, tous sinon.
const STRIDE: usize = if cfg!(miri) { 25 } else { 1 };

/// Fichier lu, avec ses vérifications d'en-tête : algorithme, schéma, et
/// nombre de vecteurs annoncé égal au nombre lu.
fn load(text: &str, algorithm: &str, schema: &str) -> Value {
    let doc = json::parse(text);
    assert_eq!(doc.get("algorithm").str(), algorithm);
    assert_eq!(doc.get("schema").str(), schema);
    let count: usize = doc
        .get("testGroups")
        .array()
        .iter()
        .map(|g| g.get("tests").array().len())
        .sum();
    assert_eq!(count as u64, doc.get("numberOfTests").u64());
    doc
}

/// Tous les vecteurs `(groupe, vecteur)`, dans l'ordre du fichier, un sur
/// `STRIDE` sous Miri.
fn cases(doc: &Value) -> Vec<(&Value, &Value)> {
    doc.get("testGroups")
        .array()
        .iter()
        .flat_map(|g| g.get("tests").array().iter().map(move |t| (g, t)))
        .step_by(STRIDE)
        .collect()
}

/// Bilan d'un fichier : combien de vecteurs acceptés, refusés, et refusés
/// par le type (inexprimables).
#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    accepted: usize,
    refused: usize,
    unrepresentable: usize,
}

#[cfg(feature = "sign")]
mod ed25519 {
    use super::{STRIDE, Tally, cases, hex, load};
    use onyx_crypto::CryptoError;
    use onyx_crypto::sign::{self, PublicKey, Signature};

    const FILE: &str = include_str!("../../../tests/vecteurs/wycheproof/ed25519_test.json");

    /// Valides : acceptés. Invalides : refusés. « Acceptables » (clé de
    /// petit ordre ou à composante de torsion, signature juste pour
    /// l'équation avec cofacteur) : **refusés par Onyx, écart voulu** — la
    /// clé elle-même est refusée (`InvalidKey`), parce qu'une clé honnête,
    /// `[s]B`, n'en a jamais (conception §6). Wycheproof admet ce choix
    /// (« implementations may reject them under a stricter subgroup
    /// policy »).
    #[test]
    fn every_vector_judged() {
        let doc = load(FILE, "EDDSA", "eddsa_verify_schema_v1.json");
        let mut tally = Tally::default();
        for (group, test) in cases(&doc) {
            let id = test.get("tcId").u64();
            let flags = test.get("flags").strings();
            let pk = hex(group.get("publicKey").get("pk").str());
            let key = PublicKey::from_ed25519(&pk.as_slice().try_into().unwrap());
            let sig: Result<[u8; 64], _> = hex(test.get("sig").str()).try_into();
            let msg = hex(test.get("msg").str());
            let verdict = match (&key, sig) {
                (Ok(k), Ok(s)) => Some(sign::ed25519_verify_for_vectors(
                    k,
                    &msg,
                    &Signature::from_ed25519(s),
                )),
                // Signature de longueur autre que 64 octets (tronquée,
                // suivie d'octets de trop, ou « compressée ») : le type de
                // Signature ne peut pas la porter.
                (Ok(_), Err(_)) => None,
                (Err(e), _) => Some(Err(*e)),
            };
            match (test.get("result").str(), verdict) {
                ("valid", Some(Ok(()))) => tally.accepted += 1,
                ("invalid", Some(Err(_))) => tally.refused += 1,
                ("invalid", None) => tally.unrepresentable += 1,
                ("acceptable", Some(Err(CryptoError::InvalidKey))) => {
                    assert!(
                        flags == ["MixedOrderPublicKey"] || flags == ["SmallOrderPublicKey"],
                        "vecteur {id} : écart non justifié ({flags:?})"
                    );
                    tally.refused += 1;
                }
                (result, verdict) => {
                    panic!("vecteur {id} ({flags:?}) : attendu {result}, obtenu {verdict:?}")
                }
            }
        }
        if !cfg!(miri) {
            assert_eq!(
                tally,
                Tally {
                    accepted: 117,
                    refused: 81,
                    unrepresentable: 12
                }
            );
        }
    }

    /// Onyx refuse exactement les clés des vecteurs « acceptables » : les
    /// 111 groupes, clé par clé (un sur `STRIDE` sous Miri).
    #[test]
    fn keys_refused_only_for_small_order_or_torsion() {
        let doc = load(FILE, "EDDSA", "eddsa_verify_schema_v1.json");
        for group in doc.get("testGroups").array().iter().step_by(STRIDE) {
            let pk = hex(group.get("publicKey").get("pk").str());
            let tests = group.get("tests").array();
            let flagged = tests.iter().any(|t| {
                let f = t.get("flags").strings();
                f == ["MixedOrderPublicKey"] || f == ["SmallOrderPublicKey"]
            });
            let refused = PublicKey::from_ed25519(&pk.as_slice().try_into().unwrap()).is_err();
            assert_eq!(
                refused,
                flagged,
                "clé {}",
                group.get("publicKey").get("pk").str()
            );
        }
    }
}

#[cfg(feature = "aead")]
mod xchacha20poly1305 {
    use super::commun::Exact;
    use super::{Tally, cases, hex, load};
    use onyx_crypto::{CryptoError, Key32, aead};

    const FILE: &str =
        include_str!("../../../tests/vecteurs/wycheproof/xchacha20_poly1305_test.json");

    /// Valides : `open` rend le clair et `seal`, sous le même nonce (fourni
    /// par une source exacte), rend le même chiffré. Invalides : `open`
    /// refuse (`Authentication`), ou le nonce n'a pas 24 octets et le type
    /// de `open` ne peut pas le porter.
    #[test]
    fn every_vector_judged() {
        let doc = load(FILE, "XCHACHA20-POLY1305", "aead_test_schema_v1.json");
        let mut tally = Tally::default();
        for (group, test) in cases(&doc) {
            let id = test.get("tcId").u64();
            assert_eq!(group.get("keySize").u64(), 256);
            assert_eq!(group.get("tagSize").u64(), 128);
            let key = Key32::from_bytes(hex(test.get("key").str()).try_into().unwrap());
            let iv = hex(test.get("iv").str());
            let aad = hex(test.get("aad").str());
            let msg = hex(test.get("msg").str());
            let mut sealed = hex(test.get("ct").str());
            sealed.extend_from_slice(&hex(test.get("tag").str()));
            let valid = match test.get("result").str() {
                "valid" => true,
                "invalid" => false,
                other => panic!("vecteur {id} : résultat {other}"),
            };
            let Ok(nonce) = <[u8; aead::NONCE_LEN]>::try_from(iv.as_slice()) else {
                assert!(!valid, "vecteur {id} : nonce de {} octets valide", iv.len());
                tally.unrepresentable += 1;
                continue;
            };
            let opened = aead::open(&key, &nonce, &aad, &sealed);
            if valid {
                assert_eq!(opened.unwrap().expose(), msg, "vecteur {id}");
                let n = aead::Nonce::random(&mut Exact(iv.clone())).unwrap();
                assert_eq!(
                    aead::seal(&key, n, &aad, &msg).unwrap(),
                    sealed,
                    "vecteur {id}"
                );
                tally.accepted += 1;
            } else {
                assert_eq!(
                    opened.err(),
                    Some(CryptoError::Authentication),
                    "vecteur {id}"
                );
                tally.refused += 1;
            }
        }
        if !cfg!(miri) {
            assert_eq!(
                tally,
                Tally {
                    accepted: 246,
                    refused: 60,
                    unrepresentable: 9
                }
            );
        }
    }
}

#[cfg(feature = "kdf")]
mod hkdf {
    use std::sync::OnceLock;

    use super::{Tally, cases, hex, load};
    use onyx_crypto::{CryptoError, Domain, hkdf_sha256_for_vectors, hkdf_sha512_for_vectors};

    const SHA256: &str = include_str!("../../../tests/vecteurs/wycheproof/hkdf_sha256_test.json");
    const SHA512: &str = include_str!("../../../tests/vecteurs/wycheproof/hkdf_sha512_test.json");

    type Derive = fn(&[u8], &[u8], &[u8], &mut [u8]) -> Result<(), CryptoError>;

    /// Valides : la sortie attendue. Invalides (longueur au-delà de 255
    /// blocs) : `CryptoError::Length`. Un sel vide vaut un sel de zéros
    /// (RFC 5869, §2.2) : Onyx passe toujours le sel, vide compris.
    fn judge(text: &str, algorithm: &str, derive: Derive) -> Tally {
        let doc = load(text, algorithm, "hkdf_test_schema_v1.json");
        let mut tally = Tally::default();
        for (_, test) in cases(&doc) {
            let id = test.get("tcId").u64();
            let mut out = vec![0u8; usize::try_from(test.get("size").u64()).unwrap()];
            let result = derive(
                &hex(test.get("salt").str()),
                &hex(test.get("ikm").str()),
                &hex(test.get("info").str()),
                &mut out,
            );
            match test.get("result").str() {
                "valid" => {
                    result.unwrap();
                    assert_eq!(out, hex(test.get("okm").str()), "vecteur {id}");
                    tally.accepted += 1;
                }
                "invalid" => {
                    assert_eq!(result, Err(CryptoError::Length), "vecteur {id}");
                    tally.refused += 1;
                }
                other => panic!("vecteur {id} : résultat {other}"),
            }
        }
        tally
    }

    /// HKDF-SHA-256 par la même crate (Onyx n'en offre pas d'enveloppe).
    #[test]
    fn sha256_every_vector_judged() {
        let tally = judge(SHA256, "HKDF-SHA-256", hkdf_sha256_for_vectors);
        if !cfg!(miri) {
            assert_eq!(tally.accepted + tally.refused, 86);
            assert_eq!(tally.refused, 3);
        }
    }

    /// HKDF-SHA-512 par le chemin de `hkdf_sha512` (extraction, `info` en
    /// morceaux, expansion), sortie de longueur quelconque.
    #[test]
    fn sha512_every_vector_judged() {
        let tally = judge(SHA512, "HKDF-SHA-512", hkdf_sha512_for_vectors);
        if !cfg!(miri) {
            assert_eq!(tally.accepted + tally.refused, 83);
            assert_eq!(tally.refused, 3);
        }
    }

    /// Les vecteurs SHA-512 que l'interface publique sait exprimer (sortie
    /// de 32 octets, `info` non vide devenue l'étiquette du domaine) passent
    /// aussi par `hkdf_sha512` elle-même.
    #[test]
    fn sha512_public_interface_on_expressible_vectors() {
        static INFOS: OnceLock<Vec<(u64, Vec<u8>)>> = OnceLock::new();
        let doc = load(SHA512, "HKDF-SHA-512", "hkdf_test_schema_v1.json");
        let infos = INFOS.get_or_init(|| {
            cases(&doc)
                .into_iter()
                .map(|(_, t)| (t.get("tcId").u64(), hex(t.get("info").str())))
                .collect()
        });
        let mut checked = 0;
        for ((_, test), (id, info)) in cases(&doc).into_iter().zip(infos) {
            assert_eq!(test.get("tcId").u64(), *id);
            if test.get("size").u64() != 32 || info.is_empty() {
                continue;
            }
            let key = onyx_crypto::hkdf_sha512(
                &Domain::new(info),
                &hex(test.get("salt").str()),
                &[&hex(test.get("ikm").str())],
                &[],
            )
            .unwrap();
            assert_eq!(
                key.expose().to_vec(),
                hex(test.get("okm").str()),
                "vecteur {id}"
            );
            checked += 1;
        }
        assert!(checked > 0 || cfg!(miri));
    }
}
