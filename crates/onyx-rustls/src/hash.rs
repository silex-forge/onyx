//! SHA-256 et SHA-384 de `tls::hash` : empreintes et transcription.

use alloc::boxed::Box;

use onyx_crypto::tls::hash::{self as onyx, HashAlgorithm, Transcript};
use rustls::crypto::hash::{self, Context, Output};

pub(crate) struct Hash(HashAlgorithm);

pub(crate) static SHA256: Hash = Hash(HashAlgorithm::Sha256);
pub(crate) static SHA384: Hash = Hash(HashAlgorithm::Sha384);

impl hash::Hash for Hash {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Running(Transcript::new(self.0)))
    }

    fn hash(&self, data: &[u8]) -> Output {
        Output::new(onyx::hash(self.0, data).as_bytes())
    }

    fn output_len(&self) -> usize {
        self.0.output_len()
    }

    fn algorithm(&self) -> hash::HashAlgorithm {
        match self.0 {
            HashAlgorithm::Sha256 => hash::HashAlgorithm::SHA256,
            HashAlgorithm::Sha384 => hash::HashAlgorithm::SHA384,
        }
    }
}

/// Transcription en cours.
struct Running(Transcript);

impl Context for Running {
    fn fork_finish(&self) -> Output {
        Output::new(self.0.current().as_bytes())
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> Output {
        Output::new(self.0.finish().as_bytes())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}
