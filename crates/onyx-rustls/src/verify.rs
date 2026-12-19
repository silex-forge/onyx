//! Vérification des signatures, pour les certificats (`rustls-webpki`) et
//! le `CertificateVerify` de TLS 1.3 : `tls::verify::verify_signature`
//! d'Onyx, rien d'autre. RSA : modules de 2 048 à 8 192 bits seulement.

use core::fmt;

use onyx_crypto::tls::verify::{SignatureScheme as Scheme, verify_signature};
use rustls::SignatureScheme;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};

/// Un algorithme de `rustls-webpki` : le schéma d'Onyx, et les deux
/// identifiants (clé publique, signature) qui le désignent.
struct Algorithm {
    scheme: Scheme,
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Onyx {:?}", self.scheme)
    }
}

impl SignatureVerificationAlgorithm for Algorithm {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_signature(self.scheme, public_key, message, signature).map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }
}

static ECDSA_P256_SHA256: Algorithm = Algorithm {
    scheme: Scheme::EcdsaP256Sha256,
    public_key: alg_id::ECDSA_P256,
    signature: alg_id::ECDSA_SHA256,
};
static ECDSA_P256_SHA384: Algorithm = Algorithm {
    scheme: Scheme::EcdsaP256Sha384,
    public_key: alg_id::ECDSA_P256,
    signature: alg_id::ECDSA_SHA384,
};
static ECDSA_P384_SHA256: Algorithm = Algorithm {
    scheme: Scheme::EcdsaP384Sha256,
    public_key: alg_id::ECDSA_P384,
    signature: alg_id::ECDSA_SHA256,
};
static ECDSA_P384_SHA384: Algorithm = Algorithm {
    scheme: Scheme::EcdsaP384Sha384,
    public_key: alg_id::ECDSA_P384,
    signature: alg_id::ECDSA_SHA384,
};
static ED25519: Algorithm = Algorithm {
    scheme: Scheme::Ed25519,
    public_key: alg_id::ED25519,
    signature: alg_id::ED25519,
};
static RSA_PKCS1_SHA256: Algorithm = Algorithm {
    scheme: Scheme::RsaPkcs1Sha256,
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PKCS1_SHA256,
};
static RSA_PKCS1_SHA384: Algorithm = Algorithm {
    scheme: Scheme::RsaPkcs1Sha384,
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PKCS1_SHA384,
};
static RSA_PKCS1_SHA512: Algorithm = Algorithm {
    scheme: Scheme::RsaPkcs1Sha512,
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PKCS1_SHA512,
};
static RSA_PSS_SHA256: Algorithm = Algorithm {
    scheme: Scheme::RsaPssSha256,
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PSS_SHA256,
};
static RSA_PSS_SHA384: Algorithm = Algorithm {
    scheme: Scheme::RsaPssSha384,
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PSS_SHA384,
};
static RSA_PSS_SHA512: Algorithm = Algorithm {
    scheme: Scheme::RsaPssSha512,
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PSS_SHA512,
};

/// Les algorithmes de vérification d'Onyx, pour `rustls` et
/// `rustls-webpki`. En TLS 1.3, la courbe est fixée par le schéma : seul
/// le premier algorithme de chaque ligne sert au `CertificateVerify`.
pub static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &ECDSA_P256_SHA256,
        &ECDSA_P256_SHA384,
        &ECDSA_P384_SHA256,
        &ECDSA_P384_SHA384,
        &ED25519,
        &RSA_PKCS1_SHA256,
        &RSA_PKCS1_SHA384,
        &RSA_PKCS1_SHA512,
        &RSA_PSS_SHA256,
        &RSA_PSS_SHA384,
        &RSA_PSS_SHA512,
    ],
    mapping: &[
        (SignatureScheme::ED25519, &[&ED25519]),
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[&ECDSA_P384_SHA384, &ECDSA_P256_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[&ECDSA_P256_SHA256, &ECDSA_P384_SHA256],
        ),
        (SignatureScheme::RSA_PSS_SHA512, &[&RSA_PSS_SHA512]),
        (SignatureScheme::RSA_PSS_SHA384, &[&RSA_PSS_SHA384]),
        (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_SHA256]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[&RSA_PKCS1_SHA512]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[&RSA_PKCS1_SHA384]),
        (SignatureScheme::RSA_PKCS1_SHA256, &[&RSA_PKCS1_SHA256]),
    ],
};
