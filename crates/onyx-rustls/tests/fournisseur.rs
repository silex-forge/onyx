//! Le fournisseur vu par `rustls`, par ses traits : calendrier de clés de
//! RFC 8448 § 3 (empreinte, HKDF, HMAC), groupe X25519, enregistrements
//! dans l'ordre des numéros seulement, échec fermé sur clé refusée.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    missing_docs
)]

use onyx_crypto::RandomError;
use onyx_rustls::{
    SharedEntropy, TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
    TLS13_CHACHA20_POLY1305_SHA256,
};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, Iv, OutboundChunks, OutboundPlainMessage,
};
use rustls::crypto::tls13::{HkdfExpander, OkmBlock};
use rustls::{ContentType, NamedGroup, ProtocolVersion, SupportedCipherSuite, Tls13CipherSuite};

#[derive(Debug)]
struct Urandom;

impl SharedEntropy for Urandom {
    fn fill(&self, out: &mut [u8]) -> Result<(), RandomError> {
        use std::io::Read;
        let mut file = std::fs::File::open("/dev/urandom").map_err(|_| RandomError)?;
        file.read_exact(out).map_err(|_| RandomError)
    }
}

static URANDOM: Urandom = Urandom;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn tls13(suite: SupportedCipherSuite) -> &'static Tls13CipherSuite {
    suite.tls13().expect("TLS 1.3 seulement")
}

/// HKDF-Expand-Label (RFC 8446, § 7.1) par l'expandeur de `rustls`.
fn expand_label(expander: &dyn HkdfExpander, len: usize, label: &str, context: &[u8]) -> Vec<u8> {
    let length = u16::try_from(len).unwrap().to_be_bytes();
    let label = format!("tls13 {label}");
    let label_len = [u8::try_from(label.len()).unwrap()];
    let context_len = [u8::try_from(context.len()).unwrap()];
    let mut out = vec![0u8; len];
    expander
        .expand_slice(
            &[&length, &label_len, label.as_bytes(), &context_len, context],
            &mut out,
        )
        .unwrap();
    out
}

const CLIENT_HELLO: &str = "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7000006130113031302010000910000000b0009000006736572766572ff01000100000a00140012001d0017001800190100010101020103010400230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c00024001";
const SERVER_HELLO: &str = "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304";
const ECDHE: &str = "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d";

/// RFC 8448 § 3, par les traits de `rustls` : secret de départ, secret de
/// poignée de main, secret de trafic du client, sa clé, son `iv` et sa
/// clé de `Finished`, puis le HMAC de `Finished`.
#[test]
fn rfc8448_key_schedule_through_rustls_traits() {
    let suite = tls13(TLS13_AES_128_GCM_SHA256);
    let hkdf = suite.hkdf_provider;
    let sha = suite.common.hash_provider;

    let early = hkdf.extract_from_zero_ikm(None);
    let empty = sha.hash(b"");
    let derived = expand_label(early.as_ref(), 32, "derived", empty.as_ref());
    assert_eq!(
        derived,
        hex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
    );

    let handshake = hkdf.extract_from_secret(Some(&derived), &hex(ECDHE));
    let mut transcript = sha.start();
    transcript.update(&hex(CLIENT_HELLO));
    let forked = transcript.fork();
    transcript.update(&hex(SERVER_HELLO));
    let hello = transcript.fork_finish();
    assert_eq!(
        hello.as_ref(),
        hex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8")
    );
    assert_eq!(
        forked.finish().as_ref(),
        sha.hash(&hex(CLIENT_HELLO)).as_ref()
    );

    let client = expand_label(handshake.as_ref(), 32, "c hs traffic", hello.as_ref());
    assert_eq!(
        client,
        hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
    );
    let traffic = hkdf.expander_for_okm(&OkmBlock::new(&client));
    assert_eq!(
        expand_label(traffic.as_ref(), 16, "key", &[]),
        hex("dbfaa693d1762c5b666af5d950258d01")
    );
    assert_eq!(
        expand_label(traffic.as_ref(), 12, "iv", &[]),
        hex("5bd3c71b836e0b76bb73265f")
    );
    let finished = expand_label(traffic.as_ref(), 32, "finished", &[]);
    assert_eq!(
        finished,
        hex("b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4")
    );
    // `expand_block` rend un bloc de la longueur de l'empreinte, égal au
    // début de l'expansion.
    let block = traffic.expand_block(&[b"onyx"]);
    let mut longer = [0u8; 40];
    traffic.expand_slice(&[b"onyx"], &mut longer).unwrap();
    assert_eq!(block.as_ref(), &longer[..32]);
    assert_eq!(traffic.hash_len(), 32);

    // HMAC de `Finished` sous la clé de `Finished` (RFC 8446, § 4.4.4).
    let tag = hkdf.hmac_sign(&OkmBlock::new(&finished), b"transcription");
    assert_eq!(tag.as_ref().len(), 32);
}

/// Une clé pseudo-aléatoire d'une autre longueur que l'empreinte est
/// refusée par Onyx : toute expansion refuse ensuite (échec fermé).
#[test]
fn expander_from_refused_key_refuses() {
    let hkdf = tls13(TLS13_AES_256_GCM_SHA384).hkdf_provider;
    let expander = hkdf.expander_for_okm(&OkmBlock::new(&[7u8; 32]));
    let mut out = [0xaau8; 16];
    assert!(expander.expand_slice(&[b"x"], &mut out).is_err());
    assert_eq!(expander.hash_len(), 48);
    // Une expansion trop longue (plus de 255 blocs) est refusée.
    let good = hkdf.expander_for_okm(&OkmBlock::new(&[7u8; 48]));
    let mut huge = vec![0u8; 255 * 48 + 1];
    assert!(good.expand_slice(&[b"x"], &mut huge).is_err());
}

// Audit du 2026-12-24 (O1). `expand_block` et `hmac_sign` ne peuvent pas
// refuser (les traits de `rustls` les tiennent pour infaillibles). Avant
// 0.18.0, un expandeur sans clé rendait un bloc **vide**, et `hmac_sign`
// signait sous cette clé vide : un `Finished` que n'importe qui calcule.
// Désormais le fournisseur s'arrête (panique) plutôt que de rendre une
// valeur dérivée d'aucun secret.

/// Un expandeur né d'une clé refusée (mauvaise longueur) ne rend aucun
/// bloc.
#[test]
#[should_panic(expected = "HKDF sans clé")]
fn block_from_refused_key_stops() {
    let hkdf = tls13(TLS13_AES_256_GCM_SHA384).hkdf_provider;
    let _ = hkdf
        .expander_for_okm(&OkmBlock::new(&[7u8; 32]))
        .expand_block(&[b"x"]);
}

/// Un expandeur né d'une matière d'entrée vide (refusée par Onyx) non
/// plus.
#[test]
#[should_panic(expected = "HKDF sans clé")]
fn block_from_empty_secret_stops() {
    let hkdf = tls13(TLS13_AES_128_GCM_SHA256).hkdf_provider;
    let _ = hkdf.extract_from_secret(None, &[]).expand_block(&[b"x"]);
}

/// HMAC sous une clé vide : aucune étiquette.
#[test]
#[should_panic(expected = "clé de HMAC")]
fn hmac_under_an_empty_key_stops() {
    let hkdf = tls13(TLS13_AES_128_GCM_SHA256).hkdf_provider;
    let _ = hkdf.hmac_sign(&OkmBlock::new(&[]), b"transcription");
}

/// HMAC sous une clé d'une autre longueur que l'empreinte (ici celle de
/// SHA-256 pour une suite SHA-384) : aucune étiquette.
#[test]
#[should_panic(expected = "clé de HMAC")]
fn hmac_under_a_key_of_another_length_stops() {
    let hkdf = tls13(TLS13_AES_256_GCM_SHA384).hkdf_provider;
    let _ = hkdf.hmac_sign(&OkmBlock::new(&[7u8; 32]), b"transcription");
}

/// Témoin : sous une clé de la longueur de l'empreinte, l'étiquette est
/// celle de HMAC-SHA-256 (clé de 32 octets `0b`, « Hi There » ; valeur
/// recalculée hors d'Onyx par `hmac` et `hashlib` de Python).
#[test]
fn hmac_under_a_key_of_the_hash_length() {
    let hkdf = tls13(TLS13_AES_128_GCM_SHA256).hkdf_provider;
    let tag = hkdf.hmac_sign(&OkmBlock::new(&[0x0b; 32]), b"Hi There");
    assert_eq!(
        tag.as_ref(),
        hex("198a607eb44bfbc69903a0f1cf2bbdc5ba0aa3f3d9ae3c1c7a3b1696a0b68cf7")
    );
}

fn record(typ: ContentType, payload: &[u8]) -> OutboundPlainMessage<'_> {
    OutboundPlainMessage {
        typ,
        version: ProtocolVersion::TLSv1_2,
        payload: OutboundChunks::Single(payload),
    }
}

/// Chaque enregistrement chiffré se déchiffre au même numéro ; tout
/// autre numéro est refusé, des deux côtés, sans faire avancer le compte.
#[test]
fn records_only_in_sequence() {
    for suite in [TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256] {
        let aead = tls13(suite).aead_alg;
        let key = || AeadKey::from([0x42u8; 32]);
        let iv = || Iv::from([0x24u8; 12]);
        let mut encrypter = aead.encrypter(key(), iv());
        let mut decrypter = aead.decrypter(key(), iv());

        let first = encrypter
            .encrypt(record(ContentType::ApplicationData, b"premier"), 0)
            .unwrap()
            .encode();
        // Même numéro une seconde fois : refusé (le nonce servirait deux fois).
        assert!(
            encrypter
                .encrypt(record(ContentType::ApplicationData, b"rejeu"), 0)
                .is_err()
        );
        // Saut : refusé aussi.
        assert!(
            encrypter
                .encrypt(record(ContentType::ApplicationData, b"saut"), 2)
                .is_err()
        );
        let second = encrypter
            .encrypt(record(ContentType::Handshake, b"second"), 1)
            .unwrap()
            .encode();
        assert_eq!(
            encrypter.encrypted_payload_len(7),
            first.len() - 5,
            "en-tête de 5 octets, puis clair, type et étiquette"
        );

        let mut buffer = second.clone();
        assert!(
            decrypter
                .decrypt(
                    InboundOpaqueMessage::new(
                        ContentType::ApplicationData,
                        ProtocolVersion::TLSv1_2,
                        &mut buffer[5..]
                    ),
                    1
                )
                .is_err(),
            "numéro 1 avant le numéro 0"
        );
        let mut buffer = first.clone();
        let plain = decrypter
            .decrypt(
                InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    &mut buffer[5..],
                ),
                0,
            )
            .unwrap();
        assert_eq!(plain.typ, ContentType::ApplicationData);
        assert_eq!(plain.payload, b"premier");

        let mut tampered = second.clone();
        tampered[6] ^= 1;
        assert!(
            decrypter
                .decrypt(
                    InboundOpaqueMessage::new(
                        ContentType::ApplicationData,
                        ProtocolVersion::TLSv1_2,
                        &mut tampered[5..]
                    ),
                    1
                )
                .is_err()
        );
        let mut buffer = second;
        let plain = decrypter
            .decrypt(
                InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    &mut buffer[5..],
                ),
                1,
            )
            .unwrap();
        assert_eq!(plain.typ, ContentType::Handshake);
        assert_eq!(plain.payload, b"second");

        // Trop court pour une étiquette.
        let mut short = [0u8; 15];
        assert!(
            decrypter
                .decrypt(
                    InboundOpaqueMessage::new(
                        ContentType::ApplicationData,
                        ProtocolVersion::TLSv1_2,
                        &mut short
                    ),
                    2
                )
                .is_err()
        );
    }
}

/// Une clé de la mauvaise longueur (32 octets pour AES-128-GCM) : Onyx la
/// refuse, et chiffrement comme déchiffrement échouent ensuite.
#[test]
fn refused_record_key_fails_closed() {
    let aead = tls13(TLS13_AES_128_GCM_SHA256).aead_alg;
    assert_eq!(aead.key_len(), 16);
    let mut encrypter = aead.encrypter(AeadKey::from([1u8; 32]), Iv::from([0u8; 12]));
    assert!(
        encrypter
            .encrypt(record(ContentType::ApplicationData, b"x"), 0)
            .is_err()
    );
    let mut decrypter = aead.decrypter(AeadKey::from([1u8; 32]), Iv::from([0u8; 12]));
    let mut buffer = [0u8; 32];
    assert!(
        decrypter
            .decrypt(
                InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    &mut buffer
                ),
                0
            )
            .is_err()
    );
    // Les secrets de trafic ne sortent pas.
    assert!(
        aead.extract_keys(AeadKey::from([1u8; 32]), Iv::from([0u8; 12]))
            .is_err()
    );
}

/// X25519 par le groupe du fournisseur : deux échanges s'accordent ; un
/// point de petit ordre (zéro) est refusé.
#[test]
fn x25519_group() {
    let provider = onyx_rustls::provider(&URANDOM);
    assert_eq!(provider.kx_groups.len(), 1);
    let group = provider.kx_groups[0];
    assert_eq!(group.name(), NamedGroup::X25519);
    let alice = group.start().unwrap();
    let bob = group.start().unwrap();
    let alice_pub = alice.pub_key().to_vec();
    let bob_pub = bob.pub_key().to_vec();
    assert_eq!(alice_pub.len(), 32);
    assert_ne!(alice_pub, bob_pub);
    let a = alice.complete(&bob_pub).unwrap();
    let b = bob.complete(&alice_pub).unwrap();
    assert_eq!(a.secret_bytes(), b.secret_bytes());

    assert!(group.start().unwrap().complete(&[0u8; 32]).is_err());
    assert!(group.start().unwrap().complete(&[9u8; 31]).is_err());
}

/// L'aléa du fournisseur remplit au-delà d'un tirage du générateur.
#[test]
fn secure_random_fills_long_buffers() {
    let provider = onyx_rustls::provider(&URANDOM);
    let mut a = vec![0u8; 70_000];
    let mut b = vec![0u8; 70_000];
    provider.secure_random.fill(&mut a).unwrap();
    provider.secure_random.fill(&mut b).unwrap();
    assert_ne!(a, b);
    assert!(a[65_536..].iter().any(|&x| x != 0));
}

/// Une source qui refuse : l'aléa et X25519 refusent aussi.
#[test]
fn failing_entropy_refused() {
    #[derive(Debug)]
    struct Dry;
    impl SharedEntropy for Dry {
        fn fill(&self, _: &mut [u8]) -> Result<(), RandomError> {
            Err(RandomError)
        }
    }
    static DRY: Dry = Dry;
    let provider = onyx_rustls::provider(&DRY);
    assert!(provider.secure_random.fill(&mut [0u8; 8]).is_err());
    assert!(provider.kx_groups[0].start().is_err());
}

/// Seules les trois suites de TLS 1.3, et aucune de TLS 1.2.
#[test]
fn only_tls13_suites() {
    let provider = onyx_rustls::provider(&URANDOM);
    assert_eq!(provider.cipher_suites.len(), 3);
    assert!(
        provider
            .cipher_suites
            .iter()
            .all(|s| s.version() == &rustls::version::TLS13)
    );
}

// --- Vérification des signatures --------------------------------------------

// Vecteurs valides de Wycheproof (révision du dépôt, voir NOTICE) : clé
// RSA de 2 048 bits en PKCS#1, comme `rustls-webpki` la donne.
// rsa_pss_2048_sha256_mgf1_32_test.json, tcId 2
const PSS_KEY: &str = "3082010a0282010100a2b451a07d0aa5f96e455671513550514a8a5b462ebef717094fa1fee82224e637f9746d3f7cafd31878d80325b6ef5a1700f65903b469429e89d6eac8845097b5ab393189db92512ed8a7711a1253facd20f79c15e8247f3d3e42e46e48c98e254a2fe9765313a03eff8f17e1a029397a1fa26a8dce26f490ed81299615d9814c22da610428e09c7d9658594266f5c021d0fceca08d945a12be82de4d1ece6b4c03145b5d3495d4ed5411eb878daf05fd7afc3e09ada0f1126422f590975a1969816f48698bcbba1b4d9cae79d460d8f9f85e7975005d9bc22c4e5ac0f7c1a45d12569a62807d3b9a02e5a530e773066f453d1f5b4c2e9cf7820283f742b9d50203010001";
const PSS_MSG: &str = "0000000000000000000000000000000000000000";
const PSS_SIG: &str = "0658c68fe0895646056d9bca422a64fe48813b4e14f0c8c4122e56d345b6813dc6286ffde014617e351c7af0a0d2c0f285def79cb734e1e055a25fa6fddc1c07da17b4b235c637413b1849c24311fa72331f4c0458c364a4916de8619b884d7e37288fad12926fc091f4851686a04fd0a504dbce3db370663a6ea6128fea86c2ca94c63e0d34d7f2c845b5d71d9a5e544451f524a451acb85c49bba7864e0a34a48613a819caf3dfd0d510c940f1df21c3373915be1f3509a557fa4d5a4e9f273e85467961133e2482c0907386454228fb0246638616fc31bbb6fa7c2361b8035994eec69a923f4c0bb0ba8696dfe8b1400c2398d7b343fdf498b1116c8de602";
// rsa_signature_2048_sha256_test.json, tcId 2
const PKCS1_KEY: &str = "3082010a0282010100a2b451a07d0aa5f96e455671513550514a8a5b462ebef717094fa1fee82224e637f9746d3f7cafd31878d80325b6ef5a1700f65903b469429e89d6eac8845097b5ab393189db92512ed8a7711a1253facd20f79c15e8247f3d3e42e46e48c98e254a2fe9765313a03eff8f17e1a029397a1fa26a8dce26f490ed81299615d9814c22da610428e09c7d9658594266f5c021d0fceca08d945a12be82de4d1ece6b4c03145b5d3495d4ed5411eb878daf05fd7afc3e09ada0f1126422f590975a1969816f48698bcbba1b4d9cae79d460d8f9f85e7975005d9bc22c4e5ac0f7c1a45d12569a62807d3b9a02e5a530e773066f453d1f5b4c2e9cf7820283f742b9d50203010001";
const PKCS1_MSG: &str = "0000000000000000000000000000000000000000";
const PKCS1_SIG: &str = "8a1b220cb2ab415dc760eb7f5bb10335a3cca269d7dbbf7d0962ba79f9cf7b43a5fc09c99a1584f07403473d6c189a836897a5b6f8ea9fa22d601e6ba5f7411fe27c638b81b1a22363583a80fce8c7df3e40fb51bd0e60d0a6653f79f3bcb7ec3e9dc14cfb5b31ab1735bca692d50ac03f979dda92747c6430f8045efa3513ba6e0ce3e9e35570e1c30c8ebe589b44192e1344ca83dfa576fc6fdc7bf1cd7cee875b001c8c02ce8d602769e4bd9d241c4857182a0089a8b67644e73eef105c550efa47a40874289395ac0c4e02fd4ba98e130a4c2d1b95521c6af4a002ac3bdc6e52122ae4c08cc3da1c896e059acbddec574ac0432f6103dd97273d8803c102";

/// L'algorithme du fournisseur pour un identifiant de signature.
fn algorithm(
    signature: rustls::pki_types::AlgorithmIdentifier,
) -> &'static dyn rustls::pki_types::SignatureVerificationAlgorithm {
    *onyx_rustls::SUPPORTED_SIG_ALGS
        .all
        .iter()
        .find(|a| a.signature_alg_id() == signature)
        .unwrap()
}

/// Chaque schéma RSA ne vérifie que ses propres signatures : une
/// signature PSS n'est pas une signature PKCS#1 v1.5, ni l'inverse, et un
/// message changé est refusé.
#[test]
fn rsa_schemes_are_not_confused() {
    use rustls::pki_types::alg_id;
    let pss = algorithm(alg_id::RSA_PSS_SHA256);
    let pkcs1 = algorithm(alg_id::RSA_PKCS1_SHA256);
    assert_eq!(pss.public_key_alg_id(), alg_id::RSA_ENCRYPTION);

    let (key, msg, sig) = (hex(PSS_KEY), hex(PSS_MSG), hex(PSS_SIG));
    pss.verify_signature(&key, &msg, &sig).unwrap();
    assert!(pkcs1.verify_signature(&key, &msg, &sig).is_err());
    assert!(pss.verify_signature(&key, b"autre", &sig).is_err());

    let (key, msg, sig) = (hex(PKCS1_KEY), hex(PKCS1_MSG), hex(PKCS1_SIG));
    pkcs1.verify_signature(&key, &msg, &sig).unwrap();
    assert!(pss.verify_signature(&key, &msg, &sig).is_err());
    assert!(
        algorithm(alg_id::RSA_PKCS1_SHA384)
            .verify_signature(&key, &msg, &sig)
            .is_err()
    );
}

/// Chaque schéma de TLS 1.3 offert a un algorithme dont la clé et la
/// signature vont ensemble ; Ed25519 d'abord.
#[test]
fn offered_schemes() {
    let mapping = onyx_rustls::SUPPORTED_SIG_ALGS.mapping;
    assert_eq!(mapping.len(), 9);
    assert_eq!(mapping[0].0, rustls::SignatureScheme::ED25519);
    assert_eq!(onyx_rustls::SUPPORTED_SIG_ALGS.all.len(), 11);
}

/// Audit du 2026-12-24 (O3) : ce que le fournisseur garantit, et rien de
/// plus. Chaque tirage naît d'un générateur neuf : il ne dépend que de deux
/// graines fraîches de la source et du numéro du générateur dans le
/// processus. Devant une source qui alterne deux réponses (elle passe les
/// contrôles de santé), deux tirages ne se répètent pas dans un même
/// processus ; mais un processus relancé les rejouerait tous : c'est à la
/// source d'être un générateur cryptographique (voir `SharedEntropy`).
#[test]
fn periodic_source_never_repeats_within_the_process() {
    use std::sync::atomic::{AtomicBool, Ordering};
    #[derive(Debug)]
    struct Alternating(AtomicBool);
    impl SharedEntropy for Alternating {
        fn fill(&self, out: &mut [u8]) -> Result<(), RandomError> {
            let odd = self.0.fetch_xor(true, Ordering::Relaxed);
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::try_from(i).unwrap().wrapping_mul(7) ^ if odd { 0x55 } else { 0 };
            }
            Ok(())
        }
    }
    static SOURCE: Alternating = Alternating(AtomicBool::new(false));
    let provider = onyx_rustls::provider(&SOURCE);
    let mut draws = Vec::new();
    for _ in 0..4 {
        let mut drawn = [0u8; 32];
        provider.secure_random.fill(&mut drawn).unwrap();
        draws.push(drawn.to_vec());
        draws.push(provider.kx_groups[0].start().unwrap().pub_key().to_vec());
    }
    for (i, a) in draws.iter().enumerate() {
        assert!(draws[..i].iter().all(|b| a != b), "tirage {i} répété");
    }
}

/// L'aléa passe par un générateur d'Onyx : ce qui sort n'est pas ce que la
/// source a donné.
#[test]
fn secure_random_is_not_the_source() {
    use std::sync::Mutex;
    #[derive(Debug)]
    struct Lcg(Mutex<u64>);
    impl Lcg {
        fn next(state: &mut u64) -> u8 {
            *state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (*state >> 56) as u8
        }
    }
    impl SharedEntropy for Lcg {
        fn fill(&self, out: &mut [u8]) -> Result<(), RandomError> {
            let mut state = self.0.lock().unwrap();
            out.iter_mut().for_each(|b| *b = Self::next(&mut state));
            Ok(())
        }
    }
    static SOURCE: Lcg = Lcg(Mutex::new(1));
    let provider = onyx_rustls::provider(&SOURCE);
    let mut drawn = [0u8; 64];
    provider.secure_random.fill(&mut drawn).unwrap();

    // Ni la suite de la source à aucun décalage (le générateur la lit
    // d'abord pour s'ensemencer).
    let mut state = 1u64;
    let source: Vec<u8> = (0..4096).map(|_| Lcg::next(&mut state)).collect();
    assert!(source.windows(drawn.len()).all(|w| w != drawn.as_slice()));
}
