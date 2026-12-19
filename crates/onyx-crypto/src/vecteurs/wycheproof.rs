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

use super::prelude::*;
use super::{hex, json};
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
    use crate::CryptoError;
    use crate::sign::{self, PublicKey, Signature};

    const FILE: &str = include_str!("../../../../tests/vecteurs/wycheproof/ed25519_test.json");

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
    use super::{Tally, cases, hex, load};
    use crate::{CryptoError, Key32, aead};

    const FILE: &str =
        include_str!("../../../../tests/vecteurs/wycheproof/xchacha20_poly1305_test.json");

    /// Valides : `open` rend le clair et `seal`, sous le même nonce (posé
    /// par `seal_for_vectors`, construction de test), rend le même chiffré.
    /// Invalides : `open` refuse (`Authentication`), ou le nonce n'a pas 24
    /// octets et le type de `open` ne peut pas le porter.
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
                assert_eq!(
                    aead::seal_for_vectors(&key, &nonce, &aad, &msg).unwrap(),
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
    use super::super::prelude::*;
    use super::{Tally, cases, hex, load};
    use crate::CryptoError;
    use crate::kdf::{hkdf_sha256_for_vectors, hkdf_sha512_for_vectors};

    const SHA256: &str =
        include_str!("../../../../tests/vecteurs/wycheproof/hkdf_sha256_test.json");
    const SHA512: &str =
        include_str!("../../../../tests/vecteurs/wycheproof/hkdf_sha512_test.json");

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

    /// HKDF-SHA-512 brute, par la même extraction et la même expansion que
    /// `hkdf_sha512` (qui y ajoute l'encadrement des morceaux), sortie de
    /// longueur quelconque.
    #[test]
    fn sha512_every_vector_judged() {
        let tally = judge(SHA512, "HKDF-SHA-512", hkdf_sha512_for_vectors);
        if !cfg!(miri) {
            assert_eq!(tally.accepted + tally.refused, 83);
            assert_eq!(tally.refused, 3);
        }
    }
}

#[cfg(feature = "legacy")]
mod legacy {
    use super::super::prelude::*;
    use super::{Tally, cases, hex, load};
    use crate::legacy::{self, Protocol};
    use crate::{CryptoError, Key16, Key32};

    const HMAC: &str = include_str!("../../../../tests/vecteurs/wycheproof/hmac_sha1_test.json");
    const PBKDF2: &str =
        include_str!("../../../../tests/vecteurs/wycheproof/pbkdf2_hmacsha1_test.json");
    const WRAP: &str = include_str!("../../../../tests/vecteurs/wycheproof/aes_wrap_test.json");

    const P: Protocol = Protocol::Wpa2;

    /// Valides : l'étiquette (entière ou tronquée à 10 octets) est le début
    /// de `hmac_sha1` et `hmac_sha1_verify` l'accepte. Invalides (étiquette
    /// modifiée) : `Authentication`.
    #[test]
    fn hmac_sha1_every_vector_judged() {
        let doc = load(HMAC, "HMACSHA1", "mac_test_schema_v1.json");
        let mut tally = Tally::default();
        for (_, test) in cases(&doc) {
            let id = test.get("tcId").u64();
            let key = hex(test.get("key").str());
            let msg = hex(test.get("msg").str());
            let tag = hex(test.get("tag").str());
            let verdict = legacy::hmac_sha1_verify(P, &key, &[&msg], &tag);
            match test.get("result").str() {
                "valid" => {
                    verdict.unwrap();
                    let full = legacy::hmac_sha1(P, &key, &[&msg]);
                    assert_eq!(&full[..tag.len()], &tag[..], "vecteur {id}");
                    tally.accepted += 1;
                }
                "invalid" => {
                    assert_eq!(verdict, Err(CryptoError::Authentication), "vecteur {id}");
                    tally.refused += 1;
                }
                other => panic!("vecteur {id} : résultat {other}"),
            }
        }
        if !cfg!(miri) {
            assert_eq!(
                tally,
                Tally {
                    accepted: 66,
                    refused: 104,
                    unrepresentable: 0
                }
            );
        }
    }

    /// Tous valides, de 16 à 65 octets de sortie, par la primitive nue
    /// (l'enveloppe publique rend 32 octets et refuse la phrase vide) ; le
    /// cas de 16 777 216 tours compris, hors Miri (sous Miri, un vecteur
    /// sur `STRIDE` d'au plus 64 tours).
    #[test]
    fn pbkdf2_hmac_sha1_every_vector_judged() {
        let doc = load(PBKDF2, "PBKDF2-HMACSHA1", "pbkdf_test_schema.json");
        let mut accepted = 0;
        for (_, test) in cases(&doc) {
            let id = test.get("tcId").u64();
            assert_eq!(test.get("result").str(), "valid", "vecteur {id}");
            let rounds = u32::try_from(test.get("iterationCount").u64()).unwrap();
            // Sous Miri, au plus 64 tours (plafond de 600 s par test).
            if cfg!(miri) && rounds > 64 {
                continue;
            }
            let mut out = vec![0u8; usize::try_from(test.get("dkLen").u64()).unwrap()];
            legacy::pbkdf2_hmac_sha1_for_vectors(
                &hex(test.get("password").str()),
                &hex(test.get("salt").str()),
                rounds,
                &mut out,
            );
            assert_eq!(out, hex(test.get("dk").str()), "vecteur {id}");
            accepted += 1;
        }
        if !cfg!(miri) {
            assert_eq!(accepted, 64);
        }
    }

    /// Enveloppe sous une clé de 128 ou 256 bits, selon le groupe.
    enum Kek {
        Aes128(Key16),
        Aes256(Key32),
    }

    impl Kek {
        fn wrap(&self, key: &[u8]) -> Result<Vec<u8>, CryptoError> {
            match self {
                Self::Aes128(k) => legacy::aes128_wrap(P, k, key),
                Self::Aes256(k) => legacy::aes256_wrap(P, k, key),
            }
        }

        fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, CryptoError> {
            match self {
                Self::Aes128(k) => legacy::aes128_unwrap(P, k, wrapped),
                Self::Aes256(k) => legacy::aes256_unwrap(P, k, wrapped),
            }
            .map(|plain| plain.expose().to_vec())
        }
    }

    /// Valides : `wrap` rend le chiffré, `unwrap` le clair. Invalides :
    /// `unwrap` refuse, et `wrap` refuse le clair s'il est de mauvaise
    /// taille. « Acceptables » (clé de 8 octets, que la RFC 3394 exclut :
    /// n ≥ 2) : **refusés, écart voulu** (`Length`). Groupes AES-192 :
    /// inexprimables (Onyx n'offre que 128 et 256 bits), comptés.
    #[test]
    fn aes_wrap_every_vector_judged() {
        let doc = load(WRAP, "AES-WRAP", "keywrap_test_schema_v1.json");
        let mut tally = Tally::default();
        for (group, test) in cases(&doc) {
            let id = test.get("tcId").u64();
            let raw = hex(test.get("key").str());
            let kek = match group.get("keySize").u64() {
                128 => Kek::Aes128(Key16::from_bytes(raw.try_into().unwrap())),
                256 => Kek::Aes256(Key32::from_bytes(raw.try_into().unwrap())),
                192 => {
                    tally.unrepresentable += 1;
                    continue;
                }
                other => panic!("vecteur {id} : clé de {other} bits"),
            };
            let msg = hex(test.get("msg").str());
            let ct = hex(test.get("ct").str());
            match test.get("result").str() {
                "valid" => {
                    assert_eq!(kek.wrap(&msg).unwrap(), ct, "vecteur {id}");
                    assert_eq!(kek.unwrap(&ct).unwrap(), msg, "vecteur {id}");
                    tally.accepted += 1;
                }
                "invalid" => {
                    assert!(kek.unwrap(&ct).is_err(), "vecteur {id}");
                    if msg.len() < 16 || !msg.len().is_multiple_of(8) {
                        assert_eq!(kek.wrap(&msg), Err(CryptoError::Length), "vecteur {id}");
                    }
                    tally.refused += 1;
                }
                "acceptable" => {
                    assert_eq!(test.get("flags").strings(), ["ShortKey"], "vecteur {id}");
                    assert_eq!(kek.wrap(&msg), Err(CryptoError::Length), "vecteur {id}");
                    assert_eq!(kek.unwrap(&ct), Err(CryptoError::Length), "vecteur {id}");
                    tally.refused += 1;
                }
                other => panic!("vecteur {id} : résultat {other}"),
            }
        }
        if !cfg!(miri) {
            assert_eq!(
                tally,
                Tally {
                    accepted: 24,
                    refused: 86,
                    unrepresentable: 55
                }
            );
        }
    }
}
