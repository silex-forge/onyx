//! L'aléa de `rustls` (aléas de la poignée de main, identifiants) : un
//! générateur d'Onyx neuf par appel, ensemencé depuis la source partagée.
//! Rien n'est gardé d'un appel à l'autre : la sortie vaut ce que vaut la
//! source à cet instant (exigence écrite sur [`SharedEntropy`]).

use onyx_crypto::Generator;
use rustls::crypto::{GetRandomFailed, SecureRandom};

use crate::{SharedEntropy, Source};

/// Plus long tirage d'un `Generator` d'Onyx.
const MAX_DRAW: usize = 65_536;

#[derive(Debug)]
pub(crate) struct Random(pub(crate) &'static dyn SharedEntropy);

impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        let mut generator = Generator::new(Source(self.0)).map_err(|_| GetRandomFailed)?;
        for chunk in buf.chunks_mut(MAX_DRAW) {
            generator.fill(chunk).map_err(|_| GetRandomFailed)?;
        }
        Ok(())
    }
}
