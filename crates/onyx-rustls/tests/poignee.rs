//! Poignées de main TLS 1.3 réelles sur l'hôte, en TCP local : client et
//! serveur `rustls` branchés sur le fournisseur d'Onyx, une poignée par
//! suite et par type de certificat. Les certificats d'essai (autorité et
//! serveur) et leurs clés sont fabriqués pendant le test, depuis
//! `/dev/urandom` : rien n'est écrit sur disque, rien n'est commité.
//!
//! Onyx ne signe ni ECDSA ni RSA : la clé du serveur signe par des crates
//! de l'arbre (`p256`, `ed25519-dalek`), ici seulement.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use ed25519_dalek::Signer as _;
use onyx_crypto::RandomError;
use onyx_rustls::{
    SharedEntropy, TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
    TLS13_CHACHA20_POLY1305_SHA256,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
    SignatureAlgorithm, SignatureScheme, StreamOwned, SupportedCipherSuite,
};

/// L'entropie de l'hôte, pour l'essai.
#[derive(Debug)]
struct Urandom;

impl SharedEntropy for Urandom {
    fn fill(&self, out: &mut [u8]) -> Result<(), RandomError> {
        let mut file = File::open("/dev/urandom").map_err(|_| RandomError)?;
        file.read_exact(out).map_err(|_| RandomError)
    }
}

static URANDOM: Urandom = Urandom;

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    URANDOM.fill(&mut out).unwrap();
    out
}

fn provider(suites: &[SupportedCipherSuite]) -> Arc<CryptoProvider> {
    let mut provider = onyx_rustls::provider(&URANDOM);
    provider.cipher_suites = suites.to_vec();
    Arc::new(provider)
}

// --- Clés d'essai, côté serveur seulement ---------------------------------

/// Une clé d'essai : Ed25519 ou ECDSA P-256, tirée à l'exécution.
#[derive(Clone)]
enum TestKey {
    Ed25519(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
}

impl std::fmt::Debug for TestKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ed25519(_) => "TestKey::Ed25519",
            Self::P256(_) => "TestKey::P256",
        })
    }
}

impl TestKey {
    fn ed25519() -> Self {
        Self::Ed25519(ed25519_dalek::SigningKey::from_bytes(&random::<32>()))
    }

    fn p256() -> Self {
        Self::P256(p256::ecdsa::SigningKey::from_slice(&random::<32>()).unwrap())
    }

    fn public_raw(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => key.verifying_key().to_bytes().to_vec(),
            Self::P256(key) => key.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
        }
    }

    fn sign_raw(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => key.sign(message).to_bytes().to_vec(),
            Self::P256(key) => {
                let signature: p256::ecdsa::Signature =
                    p256::ecdsa::signature::Signer::sign(key, message);
                signature.to_der().as_bytes().to_vec()
            }
        }
    }

    fn scheme(&self) -> SignatureScheme {
        match self {
            Self::Ed25519(_) => SignatureScheme::ED25519,
            Self::P256(_) => SignatureScheme::ECDSA_NISTP256_SHA256,
        }
    }
}

/// La même clé, pour le `CertificateVerify` du serveur.
#[derive(Debug)]
struct ServerKey(TestKey);

impl SigningKey for ServerKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        offered
            .contains(&self.0.scheme())
            .then(|| Box::new(ServerSigner(self.0.clone())) as Box<dyn rustls::sign::Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self.0 {
            TestKey::Ed25519(_) => SignatureAlgorithm::ED25519,
            TestKey::P256(_) => SignatureAlgorithm::ECDSA,
        }
    }
}

#[derive(Debug)]
struct ServerSigner(TestKey);

impl rustls::sign::Signer for ServerSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok(self.0.sign_raw(message))
    }

    fn scheme(&self) -> SignatureScheme {
        self.0.scheme()
    }
}

// --- Certificats d'essai --------------------------------------------------

/// Une autorité d'essai et un certificat de serveur pour `localhost` signé
/// par elle.
struct Pki {
    root: CertificateDer<'static>,
    chain: Vec<CertificateDer<'static>>,
    server_key: TestKey,
}

// Un encodeur DER réduit au strict nécessaire (X.509 v3, RFC 5280), pour ne
// tirer aucune crate de plus dans l'arbre de l'essai.

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap());
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    der(0x03, &[&[0u8][..], bytes].concat())
}

const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x13];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
const OID_EXT_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

impl TestKey {
    fn signature_algorithm(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(_) => seq(&[OID_ED25519]),
            Self::P256(_) => seq(&[OID_ECDSA_SHA256]),
        }
    }

    fn subject_public_key_info(&self) -> Vec<u8> {
        let algorithm = match self {
            Self::Ed25519(_) => seq(&[OID_ED25519]),
            Self::P256(_) => seq(&[OID_EC_PUBLIC_KEY, OID_P256]),
        };
        seq(&[&algorithm, &bit_string(&self.public_raw())])
    }
}

fn name(common_name: &str) -> Vec<u8> {
    let attribute = seq(&[OID_COMMON_NAME, &der(0x0c, common_name.as_bytes())]);
    seq(&[&der(0x31, &attribute)])
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let critical: &[u8] = if critical { &[0x01, 0x01, 0xff] } else { &[] };
    seq(&[oid, critical, &der(0x04, value)])
}

/// Certificat de `subject` (clé `subject_key`) signé par `issuer_key`, au
/// nom `issuer` ; valable de 2000 à 2099.
fn certificate(
    subject: &str,
    subject_key: &TestKey,
    issuer: &str,
    issuer_key: &TestKey,
    extensions: &[Vec<u8>],
) -> CertificateDer<'static> {
    // Numéro de série tiré, positif et non nul (RFC 5280, § 4.1.2.2).
    let mut serial = random::<16>();
    serial[0] = (serial[0] & 0x7f) | 0x01;
    let validity = seq(&[&der(0x17, b"000101000000Z"), &der(0x18, b"20991231235959Z")]);
    let tbs = seq(&[
        &der(0xa0, &der(0x02, &[2])),
        &der(0x02, &serial),
        &issuer_key.signature_algorithm(),
        &name(issuer),
        &validity,
        &name(subject),
        &subject_key.subject_public_key_info(),
        &der(
            0xa3,
            &seq(&extensions.iter().map(Vec::as_slice).collect::<Vec<_>>()),
        ),
    ]);
    let signature = issuer_key.sign_raw(&tbs);
    CertificateDer::from(seq(&[
        &tbs,
        &issuer_key.signature_algorithm(),
        &bit_string(&signature),
    ]))
}

fn pki(ca_key: &TestKey, server_key: TestKey) -> Pki {
    const AUTHORITY: &str = "Autorite d'essai Onyx";
    let root = certificate(
        AUTHORITY,
        ca_key,
        AUTHORITY,
        ca_key,
        &[extension(
            OID_BASIC_CONSTRAINTS,
            true,
            &seq(&[&[0x01, 0x01, 0xff]]),
        )],
    );
    let leaf = certificate(
        "localhost",
        &server_key,
        AUTHORITY,
        ca_key,
        &[
            extension(
                OID_SUBJECT_ALT_NAME,
                false,
                &seq(&[&der(0x82, b"localhost")]),
            ),
            extension(OID_EXT_KEY_USAGE, false, &seq(&[OID_SERVER_AUTH])),
        ],
    );
    Pki {
        root: root.clone(),
        chain: vec![leaf, root],
        server_key,
    }
}

// --- Poignée de main ------------------------------------------------------

/// Ce que le client a vu de la session.
struct Seen {
    suite: rustls::CipherSuite,
    version: rustls::ProtocolVersion,
    echo: String,
}

fn server_config(pki: &Pki) -> Arc<ServerConfig> {
    let key: Arc<dyn SigningKey> = Arc::new(ServerKey(pki.server_key.clone()));
    let certified = CertifiedKey::new(pki.chain.clone(), key);
    Arc::new(
        ServerConfig::builder_with_provider(provider(onyx_rustls::ALL_CIPHER_SUITES))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))),
    )
}

fn client_config(suite: SupportedCipherSuite, root: &CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(provider(&[suite]))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Un serveur d'écho d'une ligne sur 127.0.0.1, puis un client qui lui
/// envoie `line` ; rend ce que le client a vu, ou l'erreur du client.
fn handshake(
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
    line: &str,
) -> Result<Seen, std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server_thread = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(server).unwrap();
        let mut tls = BufReader::new(StreamOwned::new(conn, tcp));
        let mut received = String::new();
        if tls.read_line(&mut received).is_ok() && !received.is_empty() {
            let stream = tls.get_mut();
            stream.write_all(received.as_bytes()).unwrap();
            stream.conn.send_close_notify();
            stream.flush().unwrap();
        }
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let conn = ClientConnection::new(client, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut tls = StreamOwned::new(conn, tcp);
    let result = (|| {
        tls.write_all(line.as_bytes())?;
        tls.write_all(b"\n")?;
        tls.flush()?;
        let mut echo = String::new();
        BufReader::new(&mut tls).read_line(&mut echo)?;
        Ok(Seen {
            suite: tls.conn.negotiated_cipher_suite().unwrap().suite(),
            version: tls.conn.protocol_version().unwrap(),
            echo: echo.trim_end().to_owned(),
        })
    })();
    drop(tls);
    server_thread.join().unwrap();
    result
}

fn handshake_every_suite(ca_key: &TestKey, server_key: TestKey) {
    let pki = pki(ca_key, server_key);
    for suite in [
        TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384,
        TLS13_CHACHA20_POLY1305_SHA256,
    ] {
        let line = format!("bonjour par {:?}", suite.suite());
        let seen = handshake(server_config(&pki), client_config(suite, &pki.root), &line)
            .unwrap_or_else(|e| panic!("{:?} : {e}", suite.suite()));
        assert_eq!(seen.suite, suite.suite());
        assert_eq!(seen.version, rustls::ProtocolVersion::TLSv1_3);
        assert_eq!(seen.echo, line);
    }
}

#[test]
fn every_suite_with_an_ecdsa_p256_server_under_an_ed25519_authority() {
    handshake_every_suite(&TestKey::ed25519(), TestKey::p256());
}

#[test]
fn every_suite_with_an_ed25519_server_under_an_ecdsa_p256_authority() {
    handshake_every_suite(&TestKey::p256(), TestKey::ed25519());
}

#[test]
fn unknown_authority_refused() {
    let pki = pki(&TestKey::ed25519(), TestKey::p256());
    let stranger = self::pki(&TestKey::ed25519(), TestKey::ed25519());
    let error = handshake(
        server_config(&pki),
        client_config(TLS13_AES_128_GCM_SHA256, &stranger.root),
        "personne",
    )
    .err()
    .expect("une autorité inconnue doit être refusée");
    assert!(
        error.to_string().contains("UnknownIssuer") || error.to_string().contains("BadSignature"),
        "{error}"
    );
}

#[test]
fn private_keys_are_not_loaded() {
    let provider = onyx_rustls::provider(&URANDOM);
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(vec![0u8; 16].into());
    assert!(provider.key_provider.load_private_key(key).is_err());
}

/// Le serveur signe son `CertificateVerify` d'une autre clé que celle de
/// son certificat : la vérification d'Onyx refuse la signature.
#[test]
fn certificate_verify_under_another_key_refused() {
    let mut pki = pki(&TestKey::ed25519(), TestKey::p256());
    pki.server_key = TestKey::p256();
    let error = handshake(
        server_config(&pki),
        client_config(TLS13_CHACHA20_POLY1305_SHA256, &pki.root),
        "imposteur",
    )
    .err()
    .expect("une signature d'une autre clé doit être refusée");
    assert!(error.to_string().contains("BadSignature"), "{error}");
}
