//! Fuzzing déterministe et propriétés d'Onyx, sur l'hôte.
//!
//! Rien ici n'est cryptographique : le générateur SplitMix64 ne sert qu'à
//! fabriquer des cas reproductibles. Toutes les clés, nonces et clairs
//! produits sont des **vecteurs de test**.

pub mod mutate;
pub mod rng;
pub mod targets;
