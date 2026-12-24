//! Primitives de TLS 1.3 (`tls`) par l'interface publique : FIPS 180-4
//! (SHA-256, SHA-384), RFC 4231 (HMAC), RFC 8448 § 3 (calendrier de clés
//! et enregistrement `Finished` du client, AES-128-GCM), RFC 8032 § 7.1
//! (Ed25519), et les refus : numéros d'enregistrement, longueurs, clés.
//! Wycheproof, RFC 7748 et l'ECDHE de RFC 8448 sont rejoués dans la crate
//! (`src/vecteurs/`), où la clé X25519 peut être posée. Aucune clé réelle :
//! des vecteurs publics.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![cfg(feature = "tls")]

#[allow(dead_code)]
mod commun;

use commun::hex;
use onyx_crypto::tls::hash::{HashAlgorithm, HmacKey, Prk, Transcript, hash};
use onyx_crypto::tls::kx::X25519Secret;
use onyx_crypto::tls::record::{AeadAlgorithm, RecordOpener, RecordSealer, TAG_LEN};
use onyx_crypto::tls::verify::{SignatureScheme, verify_signature};
use onyx_crypto::{CryptoError, EntropySource, Generator, RandomError};

/// Source d'essai : suite congruentielle, déterministe (aucune clé réelle).
struct Prng(u64);
impl EntropySource for Prng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *b = self.0.to_be_bytes()[0];
        }
        Ok(())
    }
}

fn rng(seed: u64) -> Generator<Prng> {
    Generator::new(Prng(seed)).unwrap()
}

// ---- Empreintes, HMAC ------------------------------------------------------

#[test]
fn sha2_fips_180_4() {
    let sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let sha384 = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
    assert_eq!(hash(HashAlgorithm::Sha256, b"abc").as_bytes(), hex(sha256));
    assert_eq!(hash(HashAlgorithm::Sha384, b"abc").as_bytes(), hex(sha384));
    assert_eq!(
        hash(HashAlgorithm::Sha256, b"").as_bytes(),
        hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
}

/// La transcription ne dépend pas du découpage, et un instantané la laisse
/// continuer.
#[test]
fn transcript_snapshots_and_continues() {
    for algorithm in [HashAlgorithm::Sha256, HashAlgorithm::Sha384] {
        let mut t = Transcript::new(algorithm);
        assert_eq!(t.algorithm(), algorithm);
        assert_eq!(t.current(), hash(algorithm, b""));
        t.update(b"a");
        assert_eq!(t.current(), hash(algorithm, b"a"));
        t.update(b"bc");
        assert_eq!(t.current(), hash(algorithm, b"abc"));
        assert_eq!(t.finish(), hash(algorithm, b"abc"));
        assert_eq!(
            hash(algorithm, b"").as_bytes().len(),
            algorithm.output_len()
        );
    }
}

/// RFC 4231, cas 2 (clé « Jefe »), en un ou plusieurs morceaux ; étiquette
/// entière seulement, un bit faux ou une troncature refusés.
#[test]
fn hmac_rfc4231_case_2() {
    let cases = [
        (
            HashAlgorithm::Sha256,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            HashAlgorithm::Sha384,
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
        ),
    ];
    for (algorithm, expected) in cases {
        let key = HmacKey::new(algorithm, b"Jefe");
        let parts: [&[u8]; 2] = [b"what do ya want ", b"for nothing?"];
        let tag = key.sign(&parts);
        assert_eq!(tag.as_bytes(), hex(expected));
        key.verify(&parts, tag.as_bytes()).unwrap();
        let mut wrong = tag.as_bytes().to_vec();
        wrong[0] ^= 1;
        assert_eq!(key.verify(&parts, &wrong), Err(CryptoError::Authentication));
        assert_eq!(
            key.verify(&parts, &tag.as_bytes()[..16]),
            Err(CryptoError::Authentication)
        );
        assert_eq!(key.verify(&parts, &[]), Err(CryptoError::Authentication));
        assert_eq!(format!("{key:?}"), format!("HmacKey({algorithm:?}, …)"));
    }
}

// ---- HKDF : le calendrier de clés de RFC 8448 § 3 --------------------------

/// `HkdfLabel` (RFC 8446 § 7.1), construit ici comme la pile TLS le fait.
fn label(len: u16, name: &str, context: &[u8]) -> Vec<u8> {
    let mut out = len.to_be_bytes().to_vec();
    out.push(u8::try_from(6 + name.len()).unwrap());
    out.extend_from_slice(b"tls13 ");
    out.extend_from_slice(name.as_bytes());
    out.push(u8::try_from(context.len()).unwrap());
    out.extend_from_slice(context);
    out
}

fn expand(prk: &Prk, len: u16, name: &str, context: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; usize::from(len)];
    prk.expand(&[&label(len, name, context)], &mut out).unwrap();
    out
}

const CLIENT_HELLO: &str = "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7000006130113031302010000910000000b0009000006736572766572ff01000100000a00140012001d0017001800190100010101020103010400230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c00024001";
const SERVER_HELLO: &str = "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304";
const ECDHE: &str = "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d";

/// Clés et `iv` de la poignée de main, des deux côtés, depuis le secret de
/// départ sans PSK, le secret ECDHE et la transcription de RFC 8448 § 3 ;
/// puis le secret maître.
#[test]
fn rfc8448_key_schedule() {
    let sha = HashAlgorithm::Sha256;
    let early = Prk::extract_from_zero_ikm(sha, b"");
    let empty = hash(sha, b"");
    let derived = expand(&early, 32, "derived", empty.as_bytes());
    assert_eq!(
        derived,
        hex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
    );
    let handshake = Prk::extract(sha, &derived, &hex(ECDHE)).unwrap();

    let mut transcript = Transcript::new(sha);
    transcript.update(&hex(CLIENT_HELLO));
    transcript.update(&hex(SERVER_HELLO));
    let hello = transcript.current();
    assert_eq!(
        hello.as_bytes(),
        hex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8")
    );

    let client = expand(&handshake, 32, "c hs traffic", hello.as_bytes());
    let server = expand(&handshake, 32, "s hs traffic", hello.as_bytes());
    assert_eq!(
        client,
        hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
    );
    assert_eq!(
        server,
        hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
    );
    for (secret, key, iv) in [
        (
            &client,
            "dbfaa693d1762c5b666af5d950258d01",
            "5bd3c71b836e0b76bb73265f",
        ),
        (
            &server,
            "3fce516009c21727d0f2e4e86ee403bc",
            "5d313eb2671276ee13000b30",
        ),
    ] {
        let prk = Prk::from_okm(sha, secret).unwrap();
        assert_eq!(expand(&prk, 16, "key", b""), hex(key));
        assert_eq!(expand(&prk, 12, "iv", b""), hex(iv));
    }
    let client_finished = Prk::from_okm(sha, &client).unwrap();
    assert_eq!(
        expand(&client_finished, 32, "finished", b""),
        hex("b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4")
    );

    let master_salt = expand(&handshake, 32, "derived", empty.as_bytes());
    assert_eq!(
        master_salt,
        hex("43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4")
    );
    let master = Prk::extract_from_zero_ikm(sha, &master_salt);
    let mut finished_key = [0u8; 32];
    master.expand(&[b"test"], &mut finished_key).unwrap();
    // Le secret maître de RFC 8448 (18df0684…) n'est pas lisible : il est
    // jugé par une expansion, comparée à celle d'une clé posée à sa valeur.
    let known = Prk::from_okm(
        sha,
        &hex("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"),
    )
    .unwrap();
    let mut expected = [0u8; 32];
    known.expand(&[b"test"], &mut expected).unwrap();
    assert_eq!(finished_key, expected);
    assert_eq!(master.algorithm(), sha);
    assert_eq!(format!("{master:?}"), "Prk(Sha256, …)");
}

#[test]
fn hkdf_refusals() {
    let sha = HashAlgorithm::Sha384;
    assert_eq!(
        Prk::extract(sha, b"sel", b"").err(),
        Some(CryptoError::EmptyKeyMaterial)
    );
    assert_eq!(
        Prk::from_okm(sha, &[1; 32]).err(),
        Some(CryptoError::Length)
    );
    let prk = Prk::from_okm(sha, &[1; 48]).unwrap();
    let mut out = vec![0xaau8; 255 * 48 + 1];
    assert_eq!(prk.expand(&[b"x"], &mut out), Err(CryptoError::Length));
    assert!(out.iter().all(|b| *b == 0), "sortie remise à zéro");
    let mut out = vec![0u8; 255 * 48];
    prk.expand(&[b"x"], &mut out).unwrap();
    let secret = prk.expand_to_secret(&[b"x"], 48).unwrap();
    assert_eq!(secret.expose(), &out[..48]);
    assert_eq!(
        prk.hmac(&[b"m"]).as_bytes(),
        HmacKey::new(sha, &[1; 48]).sign(&[b"m"]).as_bytes()
    );
}

/// Refus à la compilation si le type de la valeur implémente `PartialEq` :
/// les deux implémentations s'appliquent alors, et `A` devient ambigu.
trait NotComparable<A> {
    fn not_comparable(&self) {}
}
impl<T: ?Sized> NotComparable<()> for T {}
struct Comparable;
impl<T: ?Sized + PartialEq> NotComparable<Comparable> for T {}

/// De même si le type implémente `Clone` (donc `Copy`).
trait NotClonable<A> {
    fn not_clonable(&self) {}
}
impl<T: ?Sized> NotClonable<()> for T {}
struct Clonable;
impl<T: Clone> NotClonable<Clonable> for T {}

/// Audit du 2026-12-24 (O2) : une étiquette HMAC n'est pas une empreinte.
/// Elle ne se compare pas par `==` (temps variable : `HmacKey::verify` est
/// la seule comparaison offerte), ne se copie pas, et ne s'imprime pas.
/// Avant 0.18.0, `sign` et `hmac` rendaient un `Digest` comparable et
/// copiable : ce test ne se compilait pas.
#[test]
fn mac_tag_is_neither_comparable_nor_copyable_nor_printed() {
    for algorithm in [HashAlgorithm::Sha256, HashAlgorithm::Sha384] {
        let key = [0x5au8; 48];
        let key = &key[..algorithm.output_len()];
        let signed = HmacKey::new(algorithm, key).sign(&[b"m"]);
        signed.not_comparable();
        signed.not_clonable();
        let derived = Prk::from_okm(algorithm, key).unwrap().hmac(&[b"m"]);
        derived.not_comparable();
        derived.not_clonable();
        assert_eq!(signed.as_bytes().len(), algorithm.output_len());
        assert_eq!(signed.as_bytes(), derived.as_bytes());
        assert_eq!(format!("{signed:?}"), "MacTag(…)");
        // L'empreinte, publique, reste comparable et imprimable.
        assert_eq!(hash(algorithm, b"m"), hash(algorithm, b"m"));
    }
}

// ---- Enregistrements ------------------------------------------------------

const CLIENT_KEY: &str = "dbfaa693d1762c5b666af5d950258d01";
const CLIENT_IV: &str = "5bd3c71b836e0b76bb73265f";

fn iv(s: &str) -> [u8; 12] {
    hex(s).try_into().unwrap()
}

/// RFC 8448 § 3 : l'enregistrement `Finished` du client (numéro 0 sous les
/// clés de poignée de main), scellé puis ouvert par l'interface publique.
#[test]
fn rfc8448_client_finished_record() {
    let mut inner = hex("14000020a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61");
    inner.push(0x16);
    let record = hex(
        "170303003575ec4dc238cce60b298044a71e219c56cc77b0517fe9b93c7a4bfc44d87f38f80338ac98fc46deb384bd1caeacab6867d726c40546",
    );
    let (header, body) = record.split_at(5);

    let mut sealer =
        RecordSealer::new(AeadAlgorithm::Aes128Gcm, &hex(CLIENT_KEY), &iv(CLIENT_IV)).unwrap();
    let nonce = sealer.next_nonce().unwrap();
    assert_eq!(nonce.seq(), 0);
    let mut sealed = inner.clone();
    let tag = sealer.seal(nonce, header, &mut sealed).unwrap();
    sealed.extend_from_slice(&tag);
    assert_eq!(sealed, body);
    assert_eq!(sealer.next_seq(), 1);

    let mut opener =
        RecordOpener::new(AeadAlgorithm::Aes128Gcm, &hex(CLIENT_KEY), &iv(CLIENT_IV)).unwrap();
    let (ct, tag) = body.split_at(body.len() - TAG_LEN);
    let mut buffer = ct.to_vec();
    opener
        .open(0, header, &mut buffer, &tag.try_into().unwrap())
        .unwrap();
    assert_eq!(buffer, inner);
    assert_eq!(opener.next_seq(), 1);
}

fn pair(aead: AeadAlgorithm) -> (RecordSealer, RecordOpener) {
    let key = vec![0x42u8; aead.key_len()];
    let iv = [0x24u8; 12];
    (
        RecordSealer::new(aead, &key, &iv).unwrap(),
        RecordOpener::new(aead, &key, &iv).unwrap(),
    )
}

/// Trois suites, plusieurs enregistrements à la suite : chaque numéro a
/// son nonce, et l'ouvreur suit.
#[test]
fn records_follow_sequence() {
    for aead in [
        AeadAlgorithm::Aes128Gcm,
        AeadAlgorithm::Aes256Gcm,
        AeadAlgorithm::ChaCha20Poly1305,
    ] {
        let (mut sealer, mut opener) = pair(aead);
        let mut previous = Vec::new();
        for seq in 0..4u64 {
            let mut data = b"meme clair".to_vec();
            let nonce = sealer.nonce_for(seq).unwrap();
            let tag = sealer.seal(nonce, b"aad", &mut data).unwrap();
            assert_ne!(data, previous, "{aead:?} : même chiffré sous deux numéros");
            previous.clone_from(&data);
            opener.open(seq, b"aad", &mut data, &tag).unwrap();
            assert_eq!(data, b"meme clair");
        }
    }
}

/// Numéros : ni retour en arrière, ni saut, ni nonce d'un autre scelleur ;
/// l'ouvreur ne prend que le numéro attendu et n'avance pas sur un refus,
/// chiffré laissé tel quel.
#[test]
fn sequence_misuse_refused() {
    let (mut sealer, mut opener) = pair(AeadAlgorithm::ChaCha20Poly1305);
    let (mut other, _) = pair(AeadAlgorithm::ChaCha20Poly1305);
    assert_eq!(sealer.nonce_for(1).err(), Some(CryptoError::Sequence));
    let foreign = other.next_nonce().unwrap();
    assert_eq!(
        sealer.seal(foreign, b"", &mut [0u8; 4]),
        Err(CryptoError::Sequence)
    );
    let nonce = sealer.next_nonce().unwrap();
    let mut data = *b"donnees";
    let tag = sealer.seal(nonce, b"h", &mut data).unwrap();
    assert_eq!(sealer.nonce_for(0).err(), Some(CryptoError::Sequence));

    assert_eq!(
        opener.open(1, b"h", &mut data.clone(), &tag),
        Err(CryptoError::Sequence)
    );
    let mut wrong = tag;
    wrong[0] ^= 1;
    let mut copy = data;
    assert_eq!(
        opener.open(0, b"h", &mut copy, &wrong),
        Err(CryptoError::Authentication)
    );
    assert_eq!(copy, data);
    assert_eq!(
        opener.open(0, b"H", &mut copy, &tag),
        Err(CryptoError::Authentication)
    );
    assert_eq!(opener.next_seq(), 0);
    opener.open(0, b"h", &mut copy, &tag).unwrap();
    assert_eq!(&copy, b"donnees");
    assert_eq!(opener.next_seq(), 1);
    assert_eq!(
        opener.open(0, b"h", &mut data, &tag),
        Err(CryptoError::Sequence)
    );
}

#[test]
fn record_key_length_checked() {
    for (aead, wrong) in [
        (AeadAlgorithm::Aes128Gcm, 32),
        (AeadAlgorithm::Aes256Gcm, 16),
        (AeadAlgorithm::ChaCha20Poly1305, 16),
    ] {
        assert_eq!(
            RecordSealer::new(aead, &vec![0; wrong], &[0; 12]).err(),
            Some(CryptoError::Length)
        );
        assert_eq!(
            RecordOpener::new(aead, &vec![0; wrong], &[0; 12]).err(),
            Some(CryptoError::Length)
        );
    }
    let (sealer, opener) = pair(AeadAlgorithm::Aes128Gcm);
    assert_eq!(format!("{sealer:?}"), "RecordSealer(n° 0)");
    assert_eq!(format!("{opener:?}"), "RecordOpener(n° 0)");
}

// ---- X25519 ---------------------------------------------------------------

#[test]
fn x25519_agreement_between_two_random_keys() {
    let mut rng = rng(7);
    let a = X25519Secret::random(&mut rng).unwrap();
    let b = X25519Secret::random(&mut rng).unwrap();
    let (pa, pb) = (a.public_key(), b.public_key());
    assert_ne!(pa, pb);
    assert_eq!(format!("{a:?}"), "X25519Secret(…)");
    let ka = a.agree(&pb).unwrap();
    let kb = b.agree(&pa).unwrap();
    assert_eq!(ka.expose(), kb.expose());
}

/// Points de petit ordre (secret nul) : refusés (RFC 8446 § 7.4.2).
#[test]
fn x25519_low_order_points_refused() {
    let mut one = [0u8; 32];
    one[0] = 1;
    for point in [[0u8; 32], one] {
        let secret = X25519Secret::random(&mut rng(9)).unwrap();
        assert_eq!(secret.agree(&point).err(), Some(CryptoError::InvalidKey));
    }
}

// ---- Signatures -----------------------------------------------------------

/// RFC 8032 § 7.1, TEST 2 : Ed25519 strict, message tel quel.
#[test]
fn ed25519_rfc8032_test_2() {
    let key = hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let signature = hex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    let scheme = SignatureScheme::Ed25519;
    verify_signature(scheme, &key, &[0x72], &signature).unwrap();
    assert_eq!(
        verify_signature(scheme, &key, &[0x73], &signature),
        Err(CryptoError::Signature)
    );
    assert_eq!(
        verify_signature(scheme, &key[..31], &[0x72], &signature),
        Err(CryptoError::InvalidKey)
    );
    assert_eq!(
        verify_signature(scheme, &key, &[0x72], &signature[..63]),
        Err(CryptoError::Signature)
    );
    // Clé de petit ordre : refusée.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert_eq!(
        verify_signature(scheme, &identity, &[0x72], &signature),
        Err(CryptoError::InvalidKey)
    );
}

/// Wycheproof, `ecdsa_secp256r1_sha256_test.json` et
/// `ecdsa_secp384r1_sha384_test.json`, vecteur 2 (« pseudorandom
/// signature », valide) : clé non compressée, message `4d7367`, signature
/// DER, ordre `n` du groupe. Dans les deux, `s` dépasse `n / 2`.
struct EcdsaVector {
    scheme: SignatureScheme,
    key: &'static str,
    signature: &'static str,
    order: &'static str,
}

const ECDSA_MESSAGE: [u8; 3] = [0x4d, 0x73, 0x67];

const ECDSA_VECTORS: [EcdsaVector; 2] = [
    EcdsaVector {
        scheme: SignatureScheme::EcdsaP256Sha256,
        key: "0404aaec73635726f213fb8a9e64da3b8632e41495a944d0045b522eba7240fad5
              87d9315798aaa3a5ba01775787ced05eaaf7b4e09fc81d6d1aa546e8365d525d",
        signature: "30450220530bd6b0c9af2d69ba897f6b5fb59695cfbf33afe66dbadcf5b8d2a2a6538e23
                    022100d85e489cb7a161fd55ededcedbf4cc0c0987e3e3f0f242cae934c72caa3f43e9",
        order: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    },
    EcdsaVector {
        scheme: SignatureScheme::EcdsaP384Sha384,
        key: "0429bdb76d5fa741bfd70233cb3a66cc7d44beb3b0663d92a8136650478bcefb61
              ef182e155a54345a5e8e5e88f064e5bc9a525ab7f764dad3dae1468c2b419f3b
              62b9ba917d5e8c4fb1ec47404a3fc76474b2713081be9db4c00e043ada9fc4a3",
        signature: "3066023100d7143a836608b25599a7f28dec6635494c2992ad1e2bbeecb7ef601a9c01746e
                    710ce0d9c48accb38a79ede5b9638f3402310080f9e165e8c61035bf8aa7b5533960e46dd0
                    e211c904a064edb6de41f797c0eae4e327612ee3f816f4157272bb4fabc9",
        order: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf
                581a0db248b0a77aecec196accc52973",
    },
];

/// Audit du 2026-12-24 : la clé d'un certificat n'est lue que sous sa
/// forme non compressée (`04 ‖ x ‖ y`). `p256` et `p384` liraient aussi la
/// forme compressée (`02`/`03 ‖ x`) et la forme compacte (`05 ‖ x`) :
/// avant 0.18.0, la clé compressée du vecteur vérifiait sa signature.
#[test]
fn ecdsa_only_uncompressed_keys_are_read() {
    for vector in &ECDSA_VECTORS {
        let (key, signature) = (hex(vector.key), hex(vector.signature));
        let verify = |key: &[u8]| verify_signature(vector.scheme, key, &ECDSA_MESSAGE, &signature);
        let field = (key.len() - 1) / 2;
        let (x, y) = key[1..].split_at(field);
        // Témoin : la clé non compressée vérifie. (Sous Miri, une
        // vérification ECDSA dépasse le plafond de durée : voir
        // scripts/miri-ignores.txt ; les refus ci-dessous y passent.)
        if !cfg!(miri) {
            assert_eq!(verify(&key), Ok(()));
        }
        // Compressée, de la bonne parité (le même point) puis de l'autre.
        let parity = 2 + (y[field - 1] & 1);
        for tag in [parity, parity ^ 1] {
            let compressed = [&[tag][..], x].concat();
            assert_eq!(
                verify(&compressed),
                Err(CryptoError::InvalidKey),
                "{tag:02x}"
            );
        }
        // Compacte, hybride (06, 07), identité (00), octet de forme absent.
        for tag in [5u8, 6, 7, 0] {
            let short = [&[tag][..], x].concat();
            assert_eq!(verify(&short), Err(CryptoError::InvalidKey), "{tag:02x}");
            let long = [&[tag][..], x, y].concat();
            assert_eq!(verify(&long), Err(CryptoError::InvalidKey), "{tag:02x}");
        }
        assert_eq!(verify(&[0]), Err(CryptoError::InvalidKey));
        assert_eq!(verify(&key[1..]), Err(CryptoError::InvalidKey));
    }
}

/// `n − s`, gros-boutiste, de la longueur de `n`.
fn negate(order: &[u8], s: &[u8]) -> Vec<u8> {
    let mut s = s.to_vec();
    while s.len() < order.len() {
        s.insert(0, 0);
    }
    let mut out = vec![0u8; order.len()];
    let mut borrow = 0i16;
    for i in (0..order.len()).rev() {
        let d = i16::from(order[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(d < 0);
        out[i] = u8::try_from(d.rem_euclid(256)).unwrap();
    }
    assert_eq!(borrow, 0, "s inférieur à n");
    out
}

/// Entier DER positif minimal.
fn der_integer(value: &[u8]) -> Vec<u8> {
    let start = value.iter().position(|b| *b != 0).unwrap();
    let mut body = value[start..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    [&[0x02, u8::try_from(body.len()).unwrap()][..], &body].concat()
}

/// Audit du 2026-12-24 : un `s` haut (`s > n / 2`) est accepté, et c'est
/// voulu. ECDSA (FIPS 186-5) tient `(r, s)` et `(r, n − s)` pour valides
/// toutes deux, un signataire rend l'une ou l'autre, et TLS ne se sert
/// jamais d'une signature comme d'un identifiant : refuser les `s` hauts
/// refuserait la moitié des serveurs. Le vecteur de Wycheproof (valide) a un
/// `s` haut ; sa jumelle à `s` bas est acceptée aussi.
#[test]
#[cfg_attr(miri, ignore = "raison écrite dans scripts/miri-ignores.txt")]
fn ecdsa_high_and_low_s_are_both_accepted() {
    for vector in &ECDSA_VECTORS {
        let (key, signature) = (hex(vector.key), hex(vector.signature));
        let order = hex(vector.order);
        // SEQUENCE { INTEGER r, INTEGER s }, longueurs sur un octet.
        let skip = if signature[1] == 0x81 { 3 } else { 2 };
        let r_len = usize::from(signature[skip + 1]);
        let (r, rest) = signature[skip..].split_at(2 + r_len);
        assert_eq!((r[0], rest[0]), (0x02, 0x02));
        let s: Vec<u8> = rest[2..].iter().copied().skip_while(|b| *b == 0).collect();
        assert_eq!(s.len(), order.len());
        let low = negate(&order, &s);
        assert!(s > low, "le s du vecteur est haut");
        let body = [r, &der_integer(&low)].concat();
        let twin = [&[0x30, u8::try_from(body.len()).unwrap()][..], &body].concat();
        assert_ne!(twin, signature);
        for signature in [&signature, &twin] {
            assert_eq!(
                verify_signature(vector.scheme, &key, &ECDSA_MESSAGE, signature),
                Ok(())
            );
        }
        // Témoin : une jumelle au `s` faux d'un bit est refusée.
        let mut wrong = twin.clone();
        *wrong.last_mut().unwrap() ^= 1;
        assert_eq!(
            verify_signature(vector.scheme, &key, &ECDSA_MESSAGE, &wrong),
            Err(CryptoError::Signature)
        );
    }
}

/// Clés illisibles : `InvalidKey` pour chaque schéma, sans paniquer.
#[test]
fn unreadable_keys_refused() {
    for scheme in [
        SignatureScheme::EcdsaP256Sha256,
        SignatureScheme::EcdsaP256Sha384,
        SignatureScheme::EcdsaP384Sha256,
        SignatureScheme::EcdsaP384Sha384,
        SignatureScheme::RsaPkcs1Sha256,
        SignatureScheme::RsaPkcs1Sha384,
        SignatureScheme::RsaPkcs1Sha512,
        SignatureScheme::RsaPssSha256,
        SignatureScheme::RsaPssSha384,
        SignatureScheme::RsaPssSha512,
    ] {
        for key in [&[][..], &[4u8; 65][..], &[0x30, 0x03, 0x02, 0x01, 0x01][..]] {
            assert_eq!(
                verify_signature(scheme, key, b"m", &[0; 64]),
                Err(CryptoError::InvalidKey),
                "{scheme:?}"
            );
        }
    }
}

/// RSA : la clé de 2 048 bits de Wycheproof est lue ; tronquée à 1 024 bits
/// de module, ou d'exposant pair, refusée avant toute vérification.
#[test]
fn rsa_key_policy() {
    // Module de 1 024 bits (0x80 octets, bit de poids fort posé), e = 65537.
    let mut short = vec![0x30, 0x81, 0x89, 0x02, 0x81, 0x81, 0x00];
    short.extend(std::iter::repeat_n(0xc5u8, 127));
    short.push(0x01);
    short.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
    assert_eq!(
        verify_signature(SignatureScheme::RsaPssSha256, &short, b"m", &[1; 128]),
        Err(CryptoError::InvalidKey)
    );
    // Module de 2 048 bits, exposant pair (65536) ou 1 : refusés.
    for e in [&[0x01u8, 0x00, 0x00][..], &[0x01][..]] {
        let mut key = vec![0x30, 0x82, 0x01, 0x00, 0x02, 0x82, 0x01, 0x01, 0x00];
        key.extend(std::iter::repeat_n(0xc5u8, 255));
        key.push(0x01);
        key.push(0x02);
        key.push(u8::try_from(e.len()).unwrap());
        key.extend_from_slice(e);
        let len = u16::try_from(key.len() - 4).unwrap().to_be_bytes();
        key[2] = len[0];
        key[3] = len[1];
        assert_eq!(
            verify_signature(SignatureScheme::RsaPkcs1Sha256, &key, b"m", &[1; 256]),
            Err(CryptoError::InvalidKey),
            "e = {e:?}"
        );
    }
}
