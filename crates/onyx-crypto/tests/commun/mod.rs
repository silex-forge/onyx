//! Outils communs aux tests : hexadécimal. Chaque fichier de test n'en
//! emploie qu'une partie (`#[allow(dead_code)]` à l'inclusion).

/// Octets d'une chaîne hexadécimale (blancs ignorés).
pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(s.len().is_multiple_of(2), "hexadécimal de longueur impaire");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
