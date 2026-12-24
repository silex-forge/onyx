//! Le groupe `x25519` : `tls::kx::X25519Secret` d'Onyx, clé tirée d'un
//! générateur neuf (elle vaut ce que vaut la source à cet instant : voir
//! [`SharedEntropy`]), consommée par l'accord ; secret nul refusé.

use alloc::boxed::Box;

use onyx_crypto::Generator;
use onyx_crypto::tls::kx::{X25519_LEN, X25519Secret};
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved};

use crate::{SharedEntropy, Source};

#[derive(Debug)]
pub(crate) struct X25519(pub(crate) &'static dyn SharedEntropy);

impl SupportedKxGroup for X25519 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut generator =
            Generator::new(Source(self.0)).map_err(|_| Error::FailedToGetRandomBytes)?;
        let secret =
            X25519Secret::random(&mut generator).map_err(|_| Error::FailedToGetRandomBytes)?;
        let public = secret.public_key();
        Ok(Box::new(Active { secret, public }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

/// Échange en cours : la clé secrète, et la clé publique à envoyer.
struct Active {
    secret: X25519Secret,
    public: [u8; X25519_LEN],
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let Self { secret, .. } = *self;
        let shared = secret
            .agree(peer_pub_key)
            .map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;
        Ok(SharedSecret::from(shared.expose().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}
