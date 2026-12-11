//! Copié d'Obsidienne (`obsidienne-fuzz`), lui-même copié de Géode
//! (`geode-fuzz`), à l'identique.
//! Générateur pseudo-aléatoire SplitMix64 (Steele, Lea et Flood,
//! « Fast Splittable Pseudorandom Number Generators », OOPSLA 2014) :
//! rapide, déterministe, sans état caché. Pas cryptographique : il ne
//! sert qu'à fabriquer des entrées de test reproductibles.

/// Générateur SplitMix64.
#[derive(Clone, Debug)]
pub struct Rng {
    state: u64,
}

impl Rng {
    /// Générateur de graine `seed`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Prochain entier de 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Entier uniforme (à un biais négligeable près) dans `0..bound` ;
    /// 0 si `bound` est nul.
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next_u64().checked_rem(bound).unwrap_or(0)
    }

    /// Indice uniforme dans `0..bound` ; 0 si `bound` est nul.
    pub fn index(&mut self, bound: usize) -> usize {
        let drawn = self.below(u64::try_from(bound).unwrap_or(u64::MAX));
        usize::try_from(drawn).unwrap_or(0)
    }

    /// Élément quelconque de `items` (`fallback` si `items` est vide).
    pub fn pick<T: Copy>(&mut self, items: &[T], fallback: T) -> T {
        items
            .get(self.index(items.len()))
            .copied()
            .unwrap_or(fallback)
    }

    /// Vrai avec une probabilité d'une chance sur `n`.
    pub fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    /// Octet quelconque.
    pub fn byte(&mut self) -> u8 {
        self.next_u64().to_le_bytes()[0]
    }

    /// Remplit `out` d'octets quelconques.
    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(bytes.get(..chunk.len()).unwrap_or_default());
        }
    }

    /// `len` octets quelconques.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        self.fill(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Valeurs publiées de SplitMix64 pour la graine 1234567 (algorithme
    /// de `splitmix64.c`, S. Vigna, <https://prng.di.unimi.it/splitmix64.c>),
    /// revérifiées par une transcription indépendante en Python.
    #[test]
    fn matches_reference_sequence() {
        let mut rng = Rng::new(1_234_567);
        assert_eq!(rng.next_u64(), 6_457_827_717_110_365_317);
        assert_eq!(rng.next_u64(), 3_203_168_211_198_807_973);
        assert_eq!(rng.next_u64(), 9_817_491_932_198_370_423);
    }

    #[test]
    fn same_seed_same_bytes() {
        assert_eq!(Rng::new(7).bytes(37), Rng::new(7).bytes(37));
        assert_ne!(Rng::new(7).bytes(37), Rng::new(8).bytes(37));
    }

    #[test]
    fn below_stays_in_range() {
        let mut rng = Rng::new(3);
        assert_eq!(rng.below(0), 0);
        assert!((0..1000).all(|_| rng.below(10) < 10));
    }
}
