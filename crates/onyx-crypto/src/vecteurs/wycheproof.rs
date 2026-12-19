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

/// Comme `cases`, et encore un sur `extra` sous Miri : pour les vecteurs
/// les plus lents sous l'interpréteur (courbes, RSA, AEAD), que la CI, plus
/// lente, doit juger bien en deçà du plafond de 600 s par test. Hors Miri,
/// tous.
#[cfg(any(feature = "sign", feature = "aead", feature = "tls"))]
fn cases_thinned(doc: &Value, extra: usize) -> Vec<(&Value, &Value)> {
    let all = cases(doc);
    if cfg!(miri) {
        all.into_iter().step_by(extra).collect()
    } else {
        all
    }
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
    use super::{STRIDE, Tally, cases_thinned, hex, load};
    use crate::CryptoError;
    use crate::sign::{self, PublicKey, Signature};

    /// Sous Miri, un groupe de clés sur `STRIDE × MIRI_KEY_EXTRA`.
    const MIRI_KEY_EXTRA: usize = if cfg!(miri) { 3 } else { 1 };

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
        for (group, test) in cases_thinned(&doc, 6) {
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
    /// 111 groupes, clé par clé (un sur `STRIDE × 3` sous Miri).
    #[test]
    fn keys_refused_only_for_small_order_or_torsion() {
        let doc = load(FILE, "EDDSA", "eddsa_verify_schema_v1.json");
        for group in doc
            .get("testGroups")
            .array()
            .iter()
            .step_by(STRIDE * MIRI_KEY_EXTRA)
        {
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
    use super::{Tally, cases_thinned, hex, load};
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
        for (group, test) in cases_thinned(&doc, 3) {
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

#[cfg(feature = "tls")]
mod tls {
    use super::super::prelude::*;
    use super::{Tally, cases, cases_thinned, hex, load};
    use crate::CryptoError;
    use crate::tls::hash::{HashAlgorithm, HmacKey, hkdf_for_vectors};
    use crate::tls::kx::X25519Secret;
    use crate::tls::record::{AeadAlgorithm, NONCE_LEN, RecordOpener, RecordSealer, TAG_LEN};
    use crate::tls::verify::{SignatureScheme, verify_signature};

    macro_rules! file {
        ($name:literal) => {
            include_str!(concat!(
                "../../../../tests/vecteurs/wycheproof/",
                $name,
                "_test.json"
            ))
        };
    }

    /// Valide ⇔ `true`, invalide ⇔ `false` ; « acceptable » ⇔ `None`.
    fn verdict(test: &super::json::Value) -> Option<bool> {
        match test.get("result").str() {
            "valid" => Some(true),
            "invalid" => Some(false),
            "acceptable" => None,
            other => panic!("résultat {other}"),
        }
    }

    /// AEAD des enregistrements. TLS 1.3 n'emploie que des nonces de 12
    /// octets et des clés AES de 16 ou 32 : les autres vecteurs (nonces de
    /// 0 à 256 octets, AES-192) sont hors du type et comptés à part, quel
    /// que soit leur verdict. Valides : le scellement à nonce posé
    /// (construction de test) rend le chiffré et l'étiquette, l'ouverture
    /// rend le clair. Invalides : `Authentication`, chiffré intact.
    fn judge_aead(text: &str, algorithm: &str, pick: fn(usize) -> Option<AeadAlgorithm>) -> Tally {
        let doc = load(text, algorithm, "aead_test_schema_v1.json");
        let mut tally = Tally::default();
        for (group, test) in cases_thinned(&doc, 6) {
            let id = test.get("tcId").u64();
            assert_eq!(group.get("tagSize").u64(), 128);
            let key = hex(test.get("key").str());
            let iv = hex(test.get("iv").str());
            let (Some(aead), Ok(nonce)) =
                (pick(key.len()), <[u8; NONCE_LEN]>::try_from(iv.as_slice()))
            else {
                tally.unrepresentable += 1;
                continue;
            };
            let aad = hex(test.get("aad").str());
            let msg = hex(test.get("msg").str());
            let ct = hex(test.get("ct").str());
            let tag: [u8; TAG_LEN] = hex(test.get("tag").str()).try_into().unwrap();
            let mut buffer = ct.clone();
            let opened =
                RecordOpener::open_for_vectors(aead, &key, &nonce, &aad, &mut buffer, &tag);
            if verdict(test).unwrap() {
                opened.unwrap();
                assert_eq!(buffer, msg, "vecteur {id}");
                let mut sealed = msg.clone();
                let got =
                    RecordSealer::seal_for_vectors(aead, &key, &nonce, &aad, &mut sealed).unwrap();
                assert_eq!((sealed, got), (ct, tag), "vecteur {id}");
                tally.accepted += 1;
            } else {
                assert_eq!(opened, Err(CryptoError::Authentication), "vecteur {id}");
                assert_eq!(buffer, ct, "vecteur {id} : chiffré touché");
                tally.refused += 1;
            }
        }
        tally
    }

    #[test]
    fn aes_gcm_every_vector_judged() {
        let tally = judge_aead(file!("aes_gcm"), "AES-GCM", |len| match len {
            16 => Some(AeadAlgorithm::Aes128Gcm),
            32 => Some(AeadAlgorithm::Aes256Gcm),
            _ => None,
        });
        if !cfg!(miri) {
            assert_eq!(
                tally,
                Tally {
                    accepted: 79,
                    refused: 54,
                    unrepresentable: 183
                }
            );
        }
    }

    #[test]
    fn chacha20_poly1305_every_vector_judged() {
        let tally = judge_aead(file!("chacha20_poly1305"), "CHACHA20-POLY1305", |len| {
            (len == 32).then_some(AeadAlgorithm::ChaCha20Poly1305)
        });
        if !cfg!(miri) {
            assert_eq!(
                tally,
                Tally {
                    accepted: 256,
                    refused: 60,
                    unrepresentable: 9
                }
            );
        }
    }

    /// X25519. Valides : le secret attendu. Acceptables : le secret attendu
    /// (clé publique non canonique ou sur la tordue, réduite comme RFC 7748
    /// le veut), sauf secret nul, refusé (`InvalidKey`, RFC 8446 § 7.4.2) —
    /// et seulement lui.
    #[test]
    fn x25519_every_vector_judged() {
        let doc = load(file!("x25519"), "XDH", "xdh_comp_schema_v1.json");
        let mut tally = Tally::default();
        for (group, test) in cases_thinned(&doc, 10) {
            assert_eq!(group.get("curve").str(), "curve25519");
            let id = test.get("tcId").u64();
            let private: [u8; 32] = hex(test.get("private").str()).try_into().unwrap();
            let shared = hex(test.get("shared").str());
            let got =
                X25519Secret::from_bytes_for_vectors(private).agree(&hex(test.get("public").str()));
            if shared.iter().all(|b| *b == 0) {
                assert_eq!(verdict(test), None, "vecteur {id}");
                assert_eq!(got.err(), Some(CryptoError::InvalidKey), "vecteur {id}");
                tally.refused += 1;
            } else {
                assert_eq!(got.unwrap().expose().as_slice(), shared, "vecteur {id}");
                tally.accepted += 1;
            }
        }
        if !cfg!(miri) {
            assert_eq!(
                tally,
                Tally {
                    accepted: 487,
                    refused: 31,
                    unrepresentable: 0
                }
            );
        }
    }

    /// HMAC. Valides : l'étiquette est le début de `sign` ; entière,
    /// `verify` l'accepte. Invalides : `sign` diffère ; entière, `verify`
    /// refuse. Une étiquette tronquée n'est pas offerte par `verify` (TLS
    /// n'en emploie pas) : elle n'est jugée que par `sign`.
    fn judge_hmac(text: &str, algorithm: &str, hash: HashAlgorithm) -> Tally {
        let doc = load(text, algorithm, "mac_test_schema_v1.json");
        let mut tally = Tally::default();
        for (_, test) in cases(&doc) {
            let id = test.get("tcId").u64();
            let key = HmacKey::new(hash, &hex(test.get("key").str()));
            let msg = hex(test.get("msg").str());
            let tag = hex(test.get("tag").str());
            let sign = key.sign(&[&msg]);
            let prefix = sign.as_bytes().starts_with(&tag);
            let verified = key.verify(&[&msg], &tag);
            let valid = verdict(test).unwrap();
            assert_eq!(prefix, valid, "vecteur {id}");
            if tag.len() == hash.output_len() {
                assert_eq!(verified.is_ok(), valid, "vecteur {id}");
            } else {
                assert_eq!(verified, Err(CryptoError::Authentication), "vecteur {id}");
            }
            if valid {
                tally.accepted += 1;
            } else {
                tally.refused += 1;
            }
        }
        tally
    }

    #[test]
    fn hmac_sha256_every_vector_judged() {
        let tally = judge_hmac(file!("hmac_sha256"), "HMACSHA256", HashAlgorithm::Sha256);
        if !cfg!(miri) {
            assert_eq!((tally.accepted, tally.refused), (66, 108));
        }
    }

    #[test]
    fn hmac_sha384_every_vector_judged() {
        let tally = judge_hmac(file!("hmac_sha384"), "HMACSHA384", HashAlgorithm::Sha384);
        if !cfg!(miri) {
            assert_eq!((tally.accepted, tally.refused), (66, 108));
        }
    }

    /// HKDF de RFC 5869, telle que TLS l'emploie (extraction puis
    /// expansion). Invalides : longueur au-delà de 255 blocs, `Length`.
    fn judge_hkdf(text: &str, algorithm: &str, hash: HashAlgorithm) -> Tally {
        let doc = load(text, algorithm, "hkdf_test_schema_v1.json");
        let mut tally = Tally::default();
        for (_, test) in cases(&doc) {
            let id = test.get("tcId").u64();
            let mut out = vec![0u8; usize::try_from(test.get("size").u64()).unwrap()];
            let result = hkdf_for_vectors(
                hash,
                &hex(test.get("salt").str()),
                &hex(test.get("ikm").str()),
                &hex(test.get("info").str()),
                &mut out,
            );
            if verdict(test).unwrap() {
                result.unwrap();
                assert_eq!(out, hex(test.get("okm").str()), "vecteur {id}");
                tally.accepted += 1;
            } else {
                assert_eq!(result, Err(CryptoError::Length), "vecteur {id}");
                tally.refused += 1;
            }
        }
        tally
    }

    #[test]
    fn hkdf_sha256_every_vector_judged() {
        let tally = judge_hkdf(file!("hkdf_sha256"), "HKDF-SHA-256", HashAlgorithm::Sha256);
        if !cfg!(miri) {
            assert_eq!((tally.accepted, tally.refused), (83, 3));
        }
    }

    #[test]
    fn hkdf_sha384_every_vector_judged() {
        let tally = judge_hkdf(file!("hkdf_sha384"), "HKDF-SHA-384", HashAlgorithm::Sha384);
        if !cfg!(miri) {
            assert_eq!((tally.accepted, tally.refused), (80, 3));
        }
    }

    /// Signatures. Valides : acceptées. Invalides : refusées
    /// (`Signature`, ou `InvalidKey` pour une clé que la politique refuse).
    /// Acceptables : l'un ou l'autre, compté à part.
    fn judge_signatures(
        text: &str,
        algorithm: &str,
        schema: &str,
        scheme: SignatureScheme,
        key: fn(&super::json::Value) -> Vec<u8>,
    ) -> (Tally, usize) {
        let doc = load(text, algorithm, schema);
        let mut tally = Tally::default();
        let mut acceptable = 0;
        for (group, test) in cases_thinned(&doc, 6) {
            let id = test.get("tcId").u64();
            let got = verify_signature(
                scheme,
                &key(group),
                &hex(test.get("msg").str()),
                &hex(test.get("sig").str()),
            );
            match verdict(test) {
                Some(true) => {
                    assert_eq!(got, Ok(()), "vecteur {id}");
                    tally.accepted += 1;
                }
                Some(false) => {
                    assert!(
                        matches!(got, Err(CryptoError::Signature | CryptoError::InvalidKey)),
                        "vecteur {id} : {got:?}"
                    );
                    tally.refused += 1;
                }
                None => acceptable += 1,
            }
        }
        (tally, acceptable)
    }

    fn ecdsa_key(group: &super::json::Value) -> Vec<u8> {
        hex(group.get("publicKey").get("uncompressed").str())
    }

    fn rsa_key(group: &super::json::Value) -> Vec<u8> {
        hex(group.get("publicKeyAsn").str())
    }

    #[test]
    #[cfg_attr(miri, ignore = "raison écrite dans scripts/miri-ignores.txt")]
    fn ecdsa_every_vector_judged() {
        const SCHEMA: &str = "ecdsa_verify_schema_v1.json";
        for (text, scheme, expected) in [
            (
                file!("ecdsa_secp256r1_sha256"),
                SignatureScheme::EcdsaP256Sha256,
                (174, 310),
            ),
            (
                file!("ecdsa_secp384r1_sha384"),
                SignatureScheme::EcdsaP384Sha384,
                (194, 310),
            ),
            (
                file!("ecdsa_secp384r1_sha256"),
                SignatureScheme::EcdsaP384Sha256,
                (162, 310),
            ),
        ] {
            let (tally, acceptable) = judge_signatures(text, "ECDSA", SCHEMA, scheme, ecdsa_key);
            if !cfg!(miri) {
                assert_eq!(
                    (tally.accepted, tally.refused, acceptable),
                    (expected.0, expected.1, 0)
                );
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "raison écrite dans scripts/miri-ignores.txt")]
    fn rsa_pkcs1_every_vector_judged() {
        const SCHEMA: &str = "rsassa_pkcs1_verify_schema_v1.json";
        for (text, scheme, expected) in [
            (
                file!("rsa_signature_2048_sha256"),
                SignatureScheme::RsaPkcs1Sha256,
                (9, 249),
            ),
            (
                file!("rsa_signature_2048_sha384"),
                SignatureScheme::RsaPkcs1Sha384,
                (7, 250),
            ),
            (
                file!("rsa_signature_2048_sha512"),
                SignatureScheme::RsaPkcs1Sha512,
                (8, 250),
            ),
            (
                file!("rsa_signature_3072_sha384"),
                SignatureScheme::RsaPkcs1Sha384,
                (7, 251),
            ),
            (
                file!("rsa_signature_4096_sha512"),
                SignatureScheme::RsaPkcs1Sha512,
                (7, 251),
            ),
        ] {
            let (tally, acceptable) =
                judge_signatures(text, "RSASSA-PKCS1-v1_5", SCHEMA, scheme, rsa_key);
            if !cfg!(miri) {
                assert_eq!(
                    (tally.accepted, tally.refused, acceptable),
                    (expected.0, expected.1, 1)
                );
            }
        }
    }

    #[test]
    fn rsa_pss_every_vector_judged() {
        const SCHEMA: &str = "rsassa_pss_verify_schema_v1.json";
        for (text, scheme, expected) in [
            (
                file!("rsa_pss_2048_sha256_mgf1_32"),
                SignatureScheme::RsaPssSha256,
                (63, 45),
            ),
            (
                file!("rsa_pss_2048_sha384_mgf1_48"),
                SignatureScheme::RsaPssSha384,
                (95, 46),
            ),
            (
                file!("rsa_pss_4096_sha512_mgf1_64"),
                SignatureScheme::RsaPssSha512,
                (132, 47),
            ),
        ]
        .into_iter()
        // Sous Miri, le premier fichier seulement (RSA de 2 048 bits) : les
        // deux autres, plus longs à lire et à vérifier, dépasseraient le
        // plafond de la CI. Tous hors Miri.
        .take(if cfg!(miri) { 1 } else { 3 })
        {
            let (tally, acceptable) = judge_signatures(text, "RSASSA-PSS", SCHEMA, scheme, rsa_key);
            if !cfg!(miri) {
                assert_eq!(
                    (tally.accepted, tally.refused, acceptable),
                    (expected.0, expected.1, 0)
                );
            }
        }
    }
}
