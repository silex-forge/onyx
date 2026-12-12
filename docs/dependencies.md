# Dépendances

Onyx n'écrit aucune primitive cryptographique. La bibliothèque
`onyx-crypto` tire les seules crates ci-dessous, toutes `#![no_std]`,
épinglées à la version exacte dans le `Cargo.toml` de l'espace de travail ;
`Cargo.lock` est versionné et toute commande de `check.sh` passe en
`--locked`. Aucune ne contient de code C (contrôle de `check.sh`).
Depuis 0.3.0, chacune n'est tirée que par sa fonctionnalité (colonne
« Fonctionnalité ») ; seul `zeroize` l'est toujours.

## Directes

| Crate | Version | Licence | Fonctionnalité | Rôle | Audit publié |
|---|---|---|---|---|---|
| `chacha20poly1305` | =0.11.0 | MIT OR Apache-2.0 | `aead` | XChaCha20-Poly1305 | NCC Group, 2020, série 0.3 seulement |
| `chacha20` | =0.10.2 | MIT OR Apache-2.0 | `random` | ChaCha20 du générateur déterministe (`rng::Generator`) ; la version que `chacha20poly1305` tire déjà | NCC Group, 2020, série 0.3 seulement (même rapport) |
| `ed25519-dalek` | =3.0.0 | BSD-3-Clause | `sign` | Ed25519 (`verify_strict`, signature) | aucun sourcé à cette version |
| `curve25519-dalek` | =5.1.0 | BSD-3-Clause | `sign` | décodage canonique (`decompress_rfc8032`), contrôle de torsion | Quarkslab, 2019, série 1.x seulement |
| `argon2` | =0.6.0 | MIT OR Apache-2.0 | `password` | Argon2id | aucun |
| `hkdf` | =0.13.0 | MIT OR Apache-2.0 | `kdf` | HKDF-SHA-512 | aucun |
| `sha2` | =0.11.3 | MIT OR Apache-2.0 | `hash`, `kdf` | SHA-256, SHA-512 | aucun |
| `subtle` | =2.6.1 | BSD-3-Clause | `hash` | comparaison à temps constant | aucun |
| `zeroize` | =1.9.2 | MIT OR Apache-2.0 | toujours | effacement de la mémoire | aucun |

Fonctions activées : `argon2` sans ses fonctions par défaut, avec `alloc` et
`zeroize` ; `chacha20poly1305` sans ses fonctions par défaut, avec `zeroize` ;
`chacha20` sans ses fonctions par défaut, avec `cipher` et `zeroize` ;
`zeroize` avec `alloc` ; `ed25519-dalek` sans ses fonctions par défaut, avec
`fast` (tables précalculées de la base) et `zeroize` (les mêmes que Géode) ;
`curve25519-dalek` sans ses fonctions par défaut. Avis RustSec connus des
crates d'Ed25519, corrigés dans les versions employées : RUSTSEC-2022-0093
(oracle de double clé publique d'`ed25519-dalek`, corrigé en 2.0),
RUSTSEC-2024-0344 (canal temporel de `curve25519-dalek`, corrigé en 4.1.3).
Sources de l'état d'audit : [conception,
§9](design/conception.md#9-audit).

## Transitives

Toutes du projet RustCrypto, sous MIT OR Apache-2.0 : `aead` 0.6.1,
`base64ct` 1.8.3, `blake2` 0.11.0 (interne à Argon2 ; aussi dépendance de
test directe, pour recalculer la clé d'Argon2id depuis un bloc rendu), `block-buffer` 0.12.2,
`cfg-if` 1.0.5, `cipher` 0.5.2, `cmov` 0.5.4,
`cpufeatures` 0.3.2, `crypto-common` 0.2.2, `ctutils` 0.4.9, `digest`
0.11.3, `hmac` 0.13.0, `hybrid-array` 0.4.16, `inout` 0.2.6, `poly1305`
0.9.1, `typenum` 1.20.1, `universal-hash` 0.6.1 ; pour Ed25519,
`ed25519` 3.0.0 et `signature` 3.0.0 (RustCrypto, MIT OR Apache-2.0).

À la construction seulement (aucun code embarqué), pour `curve25519-dalek` :
`rustc_version` 0.4.1 et `semver` 1.0.28 (script de construction), et, pour
son dorsal vectoriel de l'hôte, la macro `curve25519-dalek-derive` 0.1.1
avec `proc-macro2` 1.0.107, `quote` 1.0.47, `syn` 2.0.119 et
`unicode-ident` 1.0.27 (MIT OR Apache-2.0). `fiat-crypto` 0.3.0 figure dans
`Cargo.lock` comme dorsal facultatif, jamais construit.

## Banc de fuzzing

`onyx-fuzz` (hôte, non publiée) ne tire rien de plus : `hkdf`, `sha2` et
`curve25519-dalek` y servent de référence, appelées directement.

## Cible sans `std`

Pour `x86_64-unknown-none`, les moteurs portables de `poly1305`, de
`chacha20` et de `curve25519-dalek` sont exigés (rustc 1.96.0 plante sur le
moteur AVX2 de `poly1305` et sur le dorsal vectoriel de `curve25519-dalek`) : voir [conception, §7](design/conception.md#7-cible-sans-std--le-plantage-de-rustc-1960).

## Règles

- Aucune autre dépendance à l'exécution.
- Changer une version est une décision écrite : nouvelle entrée du
  CHANGELOG, vecteurs officiels et vérification croisée repassés, état
  d'audit relu.
- Un audit de ces crates et d'Onyx est exigé avant toute version 1.0.

## Données de test

Les vecteurs de Wycheproof (C2SP, Apache-2.0) sont des fichiers JSON copiés
dans `tests/vecteurs/wycheproof/`, avec la licence du projet et leur
révision dans [NOTICE](../NOTICE) ; ce ne sont pas des crates, rien n'est
téléchargé à la construction ni à l'exécution, et les tests les lisent par
un lecteur JSON écrit pour eux (aucune dépendance de développement de plus).
