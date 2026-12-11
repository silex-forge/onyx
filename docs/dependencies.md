# Dépendances

Onyx n'écrit aucune primitive cryptographique. La bibliothèque
`onyx-crypto` tire les seules crates ci-dessous, toutes `#![no_std]`,
épinglées à la version exacte dans le `Cargo.toml` de l'espace de travail ;
`Cargo.lock` est versionné et toute commande de `check.sh` passe en
`--locked`. Aucune ne contient de code C (contrôle de `check.sh`).

## Directes

| Crate | Version | Licence | Rôle | Audit publié |
|---|---|---|---|---|
| `chacha20poly1305` | =0.11.0 | MIT OR Apache-2.0 | XChaCha20-Poly1305 | NCC Group, 2020, série 0.3 seulement |
| `argon2` | =0.6.0 | MIT OR Apache-2.0 | Argon2id | aucun |
| `hkdf` | =0.13.0 | MIT OR Apache-2.0 | HKDF-SHA-512 | aucun |
| `sha2` | =0.11.3 | MIT OR Apache-2.0 | SHA-256, SHA-512 | aucun |
| `subtle` | =2.6.1 | BSD-3-Clause | comparaison à temps constant | aucun |
| `zeroize` | =1.9.2 | MIT OR Apache-2.0 | effacement de la mémoire | aucun |

Fonctions activées : `argon2` sans ses fonctions par défaut, avec `alloc` et
`zeroize` ; `chacha20poly1305` sans ses fonctions par défaut, avec `zeroize` ;
`zeroize` avec `alloc`. Sources de l'état d'audit : [conception,
§9](design/conception.md#9-audit).

## Transitives

Toutes du projet RustCrypto, sous MIT OR Apache-2.0 : `aead` 0.6.1,
`base64ct` 1.8.3, `blake2` 0.11.0 (interne à Argon2), `block-buffer` 0.12.2,
`cfg-if` 1.0.5, `chacha20` 0.10.2, `cipher` 0.5.2, `cmov` 0.5.4,
`cpufeatures` 0.3.2, `crypto-common` 0.2.2, `ctutils` 0.4.9, `digest`
0.11.3, `hmac` 0.13.0, `hybrid-array` 0.4.16, `inout` 0.2.6, `poly1305`
0.9.1, `typenum` 1.20.1, `universal-hash` 0.6.1.

## Banc de fuzzing

`onyx-fuzz` (hôte, non publiée) ne tire rien de plus : `hkdf` et `sha2` y
servent de référence, appelées directement.

## Cible sans `std`

Pour `x86_64-unknown-none`, les moteurs portables de `poly1305` et de
`chacha20` sont exigés (rustc 1.96.0 plante sur le moteur AVX2 de
`poly1305`) : voir [conception, §7](design/conception.md#7-cible-sans-std--le-plantage-de-rustc-1960).

## Règles

- Aucune autre dépendance à l'exécution.
- Changer une version est une décision écrite : nouvelle entrée du
  CHANGELOG, vecteurs officiels et vérification croisée repassés, état
  d'audit relu.
- Un audit de ces crates et d'Onyx est exigé avant toute version 1.0.
