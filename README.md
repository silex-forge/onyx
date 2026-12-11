# Onyx

**La couche cryptographique commune de Silex.** L'onyx est la pierre dans
laquelle on gravait les sceaux : Onyx scelle, dérive et vérifie pour tout le
système. Silex est un système d'exploitation écrit en Rust, à micro-noyau ;
ses projets portent des noms de pierres et vivent sous
[`silex-forge`](https://github.com/silex-forge).

**État : 0.7.1 — corrections de la relecture adverse : HKDF encadrée sans
ambiguïté, signatures préfixées, primitives nues retirées de l'interface
(0.4.0) ; mémoire d'Argon2id effacée et paramètres lus bornés par une
politique (0.5.0) ; tests de santé de l'aléa (0.6.0) ; secrets sur le tas
et pile morte mesurée vide dans les deux profils (0.7.0) ; fuzzing
structuré, contrôle « aucun C » positif et garde étendue à UEFI (0.7.1).** Onyx est sorti, avec son historique, du dépôt du
coffre de mots de passe [Obsidienne](https://github.com/silex-forge/obsidienne),
son premier client (0.1.0) ; 0.2.0 a ajouté les signatures et le hachage par
blocs dont le répertoire d'applications Géode a besoin ; 0.3.0 l'a découpé en
fonctionnalités Cargo, aucune par défaut, et a rejoué les vecteurs de
Wycheproof ; 0.4.0 change les octets de toute dérivation et de toute
signature (rupture voulue, avant qu'un client ne les fige). Ce n'est pas une
bibliothèque prête pour la production.

## À lire avant tout : l'état d'audit

**Aucune des primitives Rust qu'Onyx enveloppe n'a d'audit publié à sa
version employée.** Les seules exceptions sourcées portent sur des versions
anciennes : `chacha20poly1305` a été audité par NCC Group en 2020, sur la
série 0.3 (Onyx emploie la 0.11) ; `curve25519-dalek` a été audité par
Quarkslab en 2019, sur la série 1.x (Onyx emploie la 5.1.0, sous
`ed25519-dalek` 3.0.0). `argon2`, `hkdf`, `sha2`, `subtle`, `zeroize` et
`ed25519-dalek` 3.0.0 n'ont, à notre connaissance, aucun audit publié. Onyx
lui-même n'a jamais été audité.

Ce qui compense, sans remplacer un audit :

- versions **figées exactement** (`=X.Y.Z`) et `Cargo.lock` versionné ;
- vecteurs officiels (RFC 8439, draft XChaCha A.3.1, RFC 5869, RFC 9106,
  RFC 8032, FIPS 180-4) et cas limites connus d'Ed25519 ;
- vecteurs de **Wycheproof** (Ed25519, XChaCha20-Poly1305, HKDF-SHA-256 et
  SHA-512 : 694 vecteurs, tous jugés), copiés avec leur provenance ; un seul
  écart, voulu et vérifié : les clés Ed25519 de petit ordre ou à torsion,
  que Wycheproof dit « acceptables », sont refusées ;
- vecteurs indépendants, engendrés une fois hors du dépôt par OpenSSL et la
  référence C d'Argon2, dont la provenance est écrite dans chaque fichier ;
- fuzzing déterministe, mutations, Miri.

**Un audit est exigé avant toute version 1.0.**

## Ce qu'Onyx garantit par construction

- **Un nonce ne sert qu'une fois** : `aead::Nonce` ne naît que d'un tirage
  de 24 octets, ne se copie ni ne se clone, et `seal` le consomme ; le
  réutiliser ne compile pas. Deux tirages ne diffèrent que si la source
  tient son contrat (voir plus bas).
- **La séparation de domaine est obligatoire et sans ambiguïté** : toute
  dérivation HKDF nomme un `Domain`, et chaque morceau (étiquette, contexte,
  matière d'entrée) est précédé de sa longueur ; deux domaines, deux
  contextes ou deux découpages différents ne donnent jamais la même entrée
  HKDF, même quand un tiers choisit une partie du contexte (depuis 0.4.0).
- **Aucune primitive nue n'est offerte** : ChaCha20-Poly1305 à nonce choisi,
  signature Ed25519 sans domaine et Argon2id sous les planchers n'existent
  que dans la construction de test d'Onyx, pour rejouer les vecteurs
  publics ; un test de compilation prouve qu'un client ne peut pas les
  nommer (depuis 0.4.0).
- **Les clés s'effacent et ne s'impriment pas** : `Key32`, `SigningKey` et
  `SecretBytes` vivent sur le tas dès leur création (les déplacer ne copie
  qu'un pointeur), sont effacées à la libération sur toute leur capacité,
  ne sont ni `Clone` ni `Copy`, et leur `Debug` ne montre que leur forme.
- **La pile morte est réécrite, et c'est mesuré dans les deux profils** :
  chaque opération qui touche un secret travaille dans un cadre que
  `scrub_stack` réécrit ensuite. `tests/effacement.rs` lit 64 Kio de pile
  morte après `hkdf_sha512`, `seal`, `open`, `argon2id`, `Key32::random`,
  `SigningKey::random` et `sign`, chacune seule, et n'y trouve ni la
  sortie, ni l'IKM, ni le PRK, ni la clé, ni le clair, ni la graine, ni le
  préfixe ou le scalaire de signature, ni le nonce `r`, en profil de test
  comme en profil optimisé (`--release`), sur la machine de mesure
  (x86_64) ; des témoins montrent que les crates nues en laissent (sortie
  de HKDF, nonce `r` d'Ed25519, clé et clair de l'AEAD sans optimisation).
  Des onze mutants qui retirent un balayage ou un effacement, neuf sont
  tués et deux sont équivalents, dits tels (`scripts/mutants-effacement.py`, depuis
  0.7.0).
- **L'aléa refuse sans entropie et refuse le manifestement faible** : toute
  fonction qui tire de l'aléa rend une erreur si la source fournie par
  l'appelant refuse, et les tests de santé de `rng::fill_checked` refusent
  un remplissage partiel, une sortie constante ou répétée et une source qui
  rend deux fois la même chose (depuis 0.6.0).
- **Une signature ne vaut que pour son usage, sa clé et son message** :
  vérification Ed25519 stricte (refus des clés non canoniques, de petit
  ordre ou à composante de torsion, de `S` et de `R` non canoniques), sous
  un `Domain` obligatoire ; forme hybride, où une signature n'est valide que
  si toutes ses moitiés le sont (la moitié post-quantique a sa place,
  vide tant qu'aucune implantation Rust auditée n'existe).
- **Les comparaisons de secrets sont à temps constant** (`digest::ct_eq`).
- **Argon2id refuse les paramètres faibles** : 64 Mio et trois passes au
  minimum ; une phrase vide est refusée.
- **Argon2id refuse les paramètres ruineux lus d'un fichier** : des
  paramètres lus passent par `KdfParams::from_untrusted` et une
  `KdfPolicy` fixée par l'appelant (par défaut 256 Mio, 4 passes, 4 voies),
  refusés avant tout calcul (depuis 0.5.0).
- **La mémoire de travail d'Argon2id est effacée** avant d'être rendue à
  l'allocateur ; un test à allocateur espion prouve que la clé ne s'en
  reconstruit plus (depuis 0.5.0).
- `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, **aucun code C** :
  ni crate `-sys`, ni `cc`, `cmake`, `bindgen` ou `pkg-config` dans l'arbre,
  aucune crate qui déclare `links`, et des scripts de construction en liste
  blanche, relus à leur version épinglée (`cpufeatures`, `curve25519-dalek`,
  `proc-macro2`, `quote` : ils n'exécutent que `rustc`), vérifié par
  `cargo tree` pour l'hôte et pour `x86_64-unknown-none` (depuis 0.7.1).

## Ce qu'Onyx ne garantit pas

- **Les canaux auxiliaires matériels** : consommation, rayonnement, fautes
  provoquées, caches partagés au-delà de ce que les crates employées
  évitent. Le temps constant est celui que promettent les crates, pas une
  mesure.
- **L'audit** : voir plus haut.
- **La qualité de l'aléa** : un générateur cloné, restauré d'un instantané
  ou dupliqué par `fork`, ou une source qui ment avec des octets
  d'apparence aléatoire, ne se reconnaît pas : ses tirages sont les mêmes
  que ceux de son jumeau et passent tout test local. Un test l'écrit ;
  c'est à la source de Silex de ne jamais être dupliquée.
- **L'effacement au-delà de ce qui est mesuré** : les registres, les zones
  de sauvegarde du processeur, les pages copiées par le système, une autre
  architecture, un autre compilateur ou d'autres options ne sont pas
  mesurés ; la mesure dit l'absence de copie sur une machine et une
  chaîne, pas une propriété du langage. Les tableaux que le client passe
  par valeur (`Key32::from_bytes`) et ses propres variables sont à lui
  (conception, §5.5).
- **Le type d'une clé ne dit pas son usage** : une même `Key32` sert de clé
  d'AEAD, de graine Ed25519 ou de sortie de dérivation ; c'est la
  séparation de domaine à la dérivation, pas le type, qui sépare les
  usages.

## Ce qu'il y a dedans (0.7.1)

Chaque famille est une fonctionnalité Cargo ; **aucune n'est active par
défaut**.

| Fonctionnalité | Module | Contenu | Crate tierce |
|---|---|---|---|
| `aead` (active `random`) | `aead` | XChaCha20-Poly1305, nonce à usage unique | `chacha20poly1305` =0.11.0 |
| `kdf` | `kdf` | HKDF-SHA-512 à domaine obligatoire | `hkdf` =0.13.0, `sha2` =0.11.3 |
| `password` | `argon` | Argon2id v0x13 à paramètres bornés | `argon2` =0.6.0 |
| `hash` | `digest` | SHA-256 d'un tenant ou en flux, comparaison à temps constant | `sha2`, `subtle` =2.6.1 |
| `sign` | `sign` | Ed25519 strict, sous domaine, de forme hybride | `ed25519-dalek` =3.0.0, `curve25519-dalek` =5.1.0 |
| `random` | `rng` | `RandomSource`, fournie par l'appelant ; clés tirées de l'aléa | — |
| (socle) | `secret` | `Key32`, `SecretBytes`, `Domain`, `scrub_stack`, `CryptoError` | `zeroize` =1.9.2 |

La suite, client par client (chiffrement par étendue pour Ardoise, à nonce
aléatoire rangé dans le pointeur, décidé ; hachage de mot de passe stockable
pour les comptes, puis TLS et SSH), est dans la
[feuille de route](docs/design/feuille-de-route.md).

## Employer Onyx

Onyx n'est pas publié sur crates.io. Un client le prend par révision git
exacte, notée dans un fichier de révision que sa porte de qualité recoupe
avec `Cargo.toml` et `Cargo.lock` (c'est ce que fait Obsidienne) :

```toml
onyx-crypto = { git = "https://github.com/silex-forge/onyx", rev = "<SHA complet>", default-features = false, features = ["sign", "hash"] }
```

Les combinaisons de Géode (`sign`, `hash`) et d'Obsidienne (`password`,
`kdf`, `aead`, `random`, `hash`) sont construites et testées par `check.sh`,
comme chaque famille seule.

**Sur une cible x86_64 sans SSE2** — `x86_64-unknown-none`, et aussi
`x86_64-unknown-uefi` (vérifié en 0.7.1) —, rustc 1.96.0 plante (SIGILL
dans LLVM) en compilant le moteur AVX2 de `poly1305` et le dorsal vectoriel
de `curve25519-dalek`. Le contournement, des moteurs portables, est une option
de compilation que Cargo ne transmet pas d'un dépôt à ses clients. Chaque
client pose dans son `.cargo/config.toml` celles des familles qu'il active,
et seulement celles-là :

```toml
[target.x86_64-unknown-none]   # de même pour [target.x86_64-unknown-uefi]
rustflags = [
    # aead
    "--cfg", 'poly1305_backend="soft"',
    "--cfg", 'chacha20_backend="soft"',
    # sign
    "--cfg", 'curve25519_dalek_backend="serial"',
]
```

Sans elles, `onyx-crypto` refuse de se construire sur cette cible et affiche
la marche à suivre, au lieu de laisser rustc planter. `hash`, `kdf`,
`password` et `random` n'en demandent aucune.

## Vérifier

```sh
./check.sh             # tout : documents, fmt, clippy, tests, doc, chaque
                       # combinaison de fonctionnalités (no_std compris),
                       # garde, aucun C, essai de la porte, fuzzing
                       # court, Miri
./check.sh --no-miri   # sans Miri
```

Chaîne stable 1.96.0 (`rust-toolchain.toml`) ; Miri sur la chaîne nocturne
figée `nightly-2026-12-06`. Le banc `onyx-fuzz` rejoue tout échec par sa
graine (`onyx-fuzz <cible> --case GRAINE`). Une étape n'est verte que si
elle a produit tous ses résultats attendus (nombre de tests Miri, de cibles
de fuzzing, de mutants jugés) ; `scripts/essai-porte.sh` le prouve à chaque
passage.

## Documents

- [Conception](docs/design/conception.md) : interface et fonctionnalités,
  invariants, modèle de menace, effacement, cible sans `std`, vecteurs et
  provenance (Wycheproof et son seul écart), audit, décisions.
- [Feuille de route par client](docs/design/feuille-de-route.md), et ses
  questions ouvertes.
- [Dépendances](docs/dependencies.md) : versions, licences, état d'audit.
- [Journal des versions](CHANGELOG.md).

## Licence

MIT OR Apache-2.0, au choix ([LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE)) ; voir [NOTICE](NOTICE).
