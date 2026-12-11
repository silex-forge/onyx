//! Mutations d'octets pour le fuzzing maison, reprises des mutations
//! génériques d'Obsidienne (`obsidienne-fuzz`, elles-mêmes de Géode) : Onyx
//! n'a pas de format, seulement des octets authentifiés, donc seules les
//! mutations qui ne supposent aucune structure restent.

use crate::rng::Rng;

/// Nombre de sortes de mutations.
pub const KINDS: u64 = 7;

/// Applique de une à trois mutations à `bytes`.
pub fn mutate(rng: &mut Rng, bytes: &mut Vec<u8>) {
    for _ in 0..=rng.below(3) {
        mutate_once(rng, bytes);
    }
}

/// Applique une mutation.
pub fn mutate_once(rng: &mut Rng, bytes: &mut Vec<u8>) {
    match rng.below(KINDS) {
        // Un bit retourné.
        0 => {
            let at = rng.index(bytes.len());
            if let Some(byte) = bytes.get_mut(at) {
                *byte ^= 1 << rng.below(8);
            }
        }
        // Un octet extrême.
        1 => {
            let at = rng.index(bytes.len());
            let value = rng.pick(&[0x00, 0xff, 0x7f, 0x80, 0x01], 0);
            if let Some(byte) = bytes.get_mut(at) {
                *byte = value;
            }
        }
        // Troncature.
        2 => bytes.truncate(rng.index(bytes.len())),
        // Octets en trop à la fin.
        3 => {
            let len = rng.index(8).saturating_add(1);
            let extra = rng.bytes(len);
            bytes.extend_from_slice(&extra);
        }
        // Une plage dupliquée.
        4 => {
            let start = rng.index(bytes.len());
            let end = start.saturating_add(rng.index(16)).min(bytes.len());
            let copy = bytes.get(start..end).unwrap_or_default().to_vec();
            bytes.splice(end..end, copy);
        }
        // Une plage retirée.
        5 => {
            let start = rng.index(bytes.len());
            let end = start
                .saturating_add(rng.index(8))
                .saturating_add(1)
                .min(bytes.len());
            bytes.drain(start..end);
        }
        // Deux octets échangés.
        _ => {
            let (a, b) = (rng.index(bytes.len()), rng.index(bytes.len()));
            if a < bytes.len() && b < bytes.len() {
                bytes.swap(a, b);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Chaque sorte de mutation tourne sans paniquer, même sur du vide.
    #[test]
    fn every_kind_survives_empty_and_small_inputs() {
        let mut rng = Rng::new(11);
        for len in [0usize, 1, 2, 40] {
            for _ in 0..500 {
                let mut bytes = rng.bytes(len);
                mutate(&mut rng, &mut bytes);
            }
        }
    }
}
